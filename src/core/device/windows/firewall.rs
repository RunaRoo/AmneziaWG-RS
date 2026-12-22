//! WFP DNS / kill-switch policy (1.0.1).
//!
//! * The policy lives in a DYNAMIC engine session (FWPM_SESSION_FLAG_DYNAMIC):
//!   Windows deletes every object when the handle closes or the process dies
//!   (normal stop, error, panic, crash, Task Manager kill). Nothing is written to
//!   the persistent BFE store, so a reboot always starts clean.
//! * All objects hang off one fixed provider and one fixed sublayer GUID.
//! * Before installing, old objects (fixed GUIDs and the persistent per-name
//!   objects of earlier development builds) are deleted through a fresh handle. Errors are
//!   logged and deletion continues with the remaining objects.
//! * Install is one transaction: old filters are removed before new ones are
//!   added, so re-installing never accumulates filters.
//! * Release deletes through a fresh handle (an hours-old handle may be stale
//!   after sleep or a BFE restart) and then closes the dynamic session.
use super::*;
use blake2::{Blake2s256, Digest};
use std::collections::HashMap;
use std::ptr::{null, null_mut};
use std::sync::LazyLock;
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::{
            IpHelper::ConvertInterfaceIndexToLuid, Ndis::NET_LUID_LH, WindowsFilteringPlatform::*,
        },
    },
    core::GUID,
};

/// Fixed provider of every AmneziaWG-RS WFP object (1.0.1+).
const PROVIDER_KEY: GUID = GUID::from_u128(0x6b1f_3a52_9c4e_4d7a_a1e3_5f20_c8d9_0a31);
/// Fixed sublayer holding every AmneziaWG-RS filter (1.0.1+).
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6b1f_3a52_9c4e_4d7a_a1e3_5f20_c8d9_0a32);
/// Display-name prefix shared by all versions (used by `--cleanup`).
const NAME_PREFIX: &str = "AmneziaWG Rust";

const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const INFINITE: u32 = u32::MAX;

const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
];

/// Provider/sublayer key of the persistent objects created by earlier development builds.
fn legacy_key(name: &str) -> GUID {
    let digest = Blake2s256::digest(format!(
        "AmneziaWG-Rust-Windows/WFP/v1/{}",
        name.to_lowercase()
    ));
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    GUID::from_u128(u128::from_le_bytes(bytes))
}
fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}
fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("WFP error 0x{status:08x}")))
    }
}
fn step(what: &str, status: u32) -> io::Result<()> {
    check(status).map_err(|e| io::Error::other(format!("{what}: {e}")))
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn condition(field: GUID, value: FWP_CONDITION_VALUE0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}
fn u8_value(v: u8) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: v },
    }
}
fn u16_value(v: u16) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: v },
    }
}
fn u32_value(v: u32) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT32,
        Anonymous: FWP_CONDITION_VALUE0_0 { uint32: v },
    }
}
fn luid_value(v: &mut u64) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: v },
    }
}

/// Owned BFE engine handle; closed on drop.
struct Engine(usize);
unsafe impl Send for Engine {}
unsafe impl Sync for Engine {}

impl Engine {
    fn open(dynamic: bool) -> io::Result<Self> {
        let mut engine: HANDLE = null_mut();
        let mut session = FWPM_SESSION0::default();
        session.txnWaitTimeoutInMSec = INFINITE;
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        step("WFP open engine", unsafe {
            FwpmEngineOpen0(
                null(),
                10, /* RPC_C_AUTHN_WINNT */
                null(),
                &session,
                &mut engine,
            )
        })?;
        Ok(Self(engine as usize))
    }
    fn handle(&self) -> HANDLE {
        self.0 as HANDLE
    }

    /// Deletes filters of `provider` on our layers. Best effort: every filter is
    /// attempted; the first error is returned after the loop.
    fn delete_filters(&self, provider: GUID) -> io::Result<usize> {
        let mut deleted = 0;
        let mut first_error = None;
        for layer in LAYERS {
            match self.delete_layer_filters(provider, layer) {
                Ok(n) => deleted += n,
                Err(e) => {
                    warn!("WFP cleanup: {e}");
                    first_error.get_or_insert(e);
                }
            }
        }
        first_error.map_or(Ok(deleted), Err)
    }

    fn delete_layer_filters(&self, provider: GUID, layer: GUID) -> io::Result<usize> {
        // Collect ids first, then delete: deleting while enumerating may skip entries.
        let mut ids = Vec::new();
        let mut template = FWPM_FILTER_ENUM_TEMPLATE0::default();
        let mut provider_key = provider;
        template.providerKey = &mut provider_key;
        template.layerKey = layer;
        template.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
        template.actionMask = u32::MAX;
        template.flags =
            FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED | FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME;
        let mut en: HANDLE = null_mut();
        step(&format!("WFP enumerate layer {:#x}", layer.data1), unsafe {
            FwpmFilterCreateEnumHandle0(self.handle(), &template, &mut en)
        })?;
        let collected = (|| -> io::Result<()> {
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
                let mut count = 0;
                check(unsafe {
                    FwpmFilterEnum0(self.handle(), en, 128, &mut entries, &mut count)
                })?;
                for i in 0..count as usize {
                    ids.push(unsafe { (**entries.add(i)).filterId });
                }
                unsafe {
                    FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut std::ffi::c_void);
                }
                if count < 128 {
                    return Ok(());
                }
            }
        })();
        unsafe {
            FwpmFilterDestroyEnumHandle0(self.handle(), en);
        }
        collected?;
        let mut first_error = None;
        let mut deleted = 0;
        for id in ids {
            let status = unsafe { FwpmFilterDeleteById0(self.handle(), id) };
            if status == 0 || status == FWP_E_FILTER_NOT_FOUND {
                deleted += 1;
            } else {
                first_error.get_or_insert(status);
            }
        }
        match first_error {
            Some(status) => Err(io::Error::other(format!(
                "WFP delete filter on layer {:#x}: WFP error 0x{status:08x}",
                layer.data1
            ))),
            None => Ok(deleted),
        }
    }

    /// Deletes filters, the sublayer(s) and the provider. Never stops early.
    fn delete_objects(&self, provider: GUID, sublayer: GUID) -> io::Result<usize> {
        let mut first_error = None;
        let deleted = match self.delete_filters(provider) {
            Ok(n) => n,
            Err(e) => {
                first_error = Some(e);
                0
            }
        };
        let status = unsafe { FwpmSubLayerDeleteByKey0(self.handle(), &sublayer) };
        if status != 0 && status != FWP_E_SUBLAYER_NOT_FOUND {
            let e = io::Error::other(format!("WFP delete sublayer: WFP error 0x{status:08x}"));
            warn!("WFP cleanup: {e}");
            first_error.get_or_insert(e);
        }
        let status = unsafe { FwpmProviderDeleteByKey0(self.handle(), &provider) };
        if status != 0 && status != FWP_E_PROVIDER_NOT_FOUND {
            let e = io::Error::other(format!("WFP delete provider: WFP error 0x{status:08x}"));
            warn!("WFP cleanup: {e}");
            first_error.get_or_insert(e);
        }
        first_error.map_or(Ok(deleted), Err)
    }

    /// Keys of every provider whose display name starts with NAME_PREFIX
    /// (all versions, any tunnel name), plus our fixed provider.
    fn our_providers(&self) -> io::Result<Vec<GUID>> {
        let mut keys = vec![PROVIDER_KEY];
        let mut en: HANDLE = null_mut();
        step("WFP enumerate providers", unsafe {
            FwpmProviderCreateEnumHandle0(self.handle(), null(), &mut en)
        })?;
        let result = (|| -> io::Result<()> {
            loop {
                let mut entries: *mut *mut FWPM_PROVIDER0 = null_mut();
                let mut count = 0;
                check(unsafe {
                    FwpmProviderEnum0(self.handle(), en, 64, &mut entries, &mut count)
                })?;
                for i in 0..count as usize {
                    let p = unsafe { &**entries.add(i) };
                    let name = unsafe { wide_to_string(p.displayData.name) };
                    if name.starts_with(NAME_PREFIX)
                        && !keys.iter().any(|k| same_guid(k, &p.providerKey))
                    {
                        keys.push(p.providerKey);
                    }
                }
                unsafe {
                    FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut std::ffi::c_void);
                }
                if count < 64 {
                    return Ok(());
                }
            }
        })();
        unsafe {
            FwpmProviderDestroyEnumHandle0(self.handle(), en);
        }
        result.map(|_| keys)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.handle());
        }
    }
}

unsafe fn wide_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    while unsafe { *p.add(len) } != 0 && len < 1024 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

static PRESERVED: LazyLock<Mutex<HashMap<String, Firewall>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Active policy. Dropping it closes the dynamic session, which deletes it.
pub struct Firewall {
    engine: Engine,
}

impl Firewall {
    fn add(
        &self,
        layer: GUID,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        permit: bool,
        weight: u8,
        name: &[u16],
    ) -> io::Result<()> {
        let mut provider = PROVIDER_KEY;
        let mut filter = FWPM_FILTER0::default();
        filter.displayData.name = name.as_ptr() as *mut u16;
        filter.providerKey = &mut provider;
        // No FWPM_FILTER_FLAG_PERSISTENT / BOOTTIME: lives only with the session.
        filter.layerKey = layer;
        filter.subLayerKey = SUBLAYER_KEY;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: weight },
        };
        filter.action.r#type = if permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();
        step(
            &format!(
                "WFP add filter layer {:#x}, permit={permit}, weight={weight}",
                layer.data1
            ),
            unsafe { FwpmFilterAdd0(self.engine.handle(), &filter, null_mut(), null_mut()) },
        )
    }

    /// Deletes stale objects of earlier runs/versions for this tunnel name.
    /// Best effort: errors are logged, never fatal.
    fn cleanup_stale(name: &str) {
        let engine = match Engine::open(false) {
            Ok(e) => e,
            Err(e) => {
                warn!("WFP self-cleanup skipped: {e}");
                return;
            }
        };
        for (what, provider, sublayer) in [
            ("current", PROVIDER_KEY, SUBLAYER_KEY),
            ("legacy (persistent)", legacy_key(name), legacy_key(name)),
        ] {
            match engine.delete_objects(provider, sublayer) {
                Ok(0) => {}
                Ok(n) => info!("WFP self-cleanup: removed {n} stale {what} filter(s)"),
                Err(e) => warn!("WFP self-cleanup ({what}) incomplete: {e}"),
            }
        }
    }

    /// `--cleanup`: removes every AmneziaWG Rust WFP object of any version and
    /// any tunnel name without starting a tunnel. Returns removed filter count.
    pub fn cleanup_all() -> io::Result<usize> {
        let engine = Engine::open(false)?;
        let mut total = 0;
        let mut first_error = None;
        for provider in engine.our_providers()? {
            // Earlier development builds used the provider key as sublayer key; 1.0.1 a fixed one.
            let sublayer = if same_guid(&provider, &PROVIDER_KEY) {
                SUBLAYER_KEY
            } else {
                provider
            };
            match engine.delete_objects(provider, sublayer) {
                Ok(n) => total += n,
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        first_error.map_or(Ok(total), Err)
    }

    pub fn install(
        name: &str,
        index: u32,
        dns: &[IpAddr],
        full_tunnel: bool,
    ) -> io::Result<Option<Self>> {
        Self::cleanup_stale(name);
        if dns.is_empty() && !full_tunnel {
            return Ok(None);
        }
        let this = Self {
            engine: Engine::open(true)?,
        };
        let mut luid = NET_LUID_LH::default();
        step("ConvertInterfaceIndexToLuid", unsafe {
            ConvertInterfaceIndexToLuid(index, &mut luid)
        })?;
        let mut luid = unsafe { luid.Value };
        let h = this.engine.handle();
        step("WFP begin transaction", unsafe {
            FwpmTransactionBegin0(h, 0)
        })?;
        let result = (|| {
            let title = wide(&format!("{NAME_PREFIX}: {name}"));
            let filter_name = wide(&format!("{NAME_PREFIX} tunnel policy: {name}"));
            let mut provider = FWPM_PROVIDER0::default();
            provider.providerKey = PROVIDER_KEY;
            provider.displayData.name = title.as_ptr() as *mut u16;
            let status = unsafe { FwpmProviderAdd0(h, &provider, null_mut()) };
            if status != FWP_E_ALREADY_EXISTS {
                step("WFP add provider", status)?;
            }
            let mut sub = FWPM_SUBLAYER0::default();
            sub.subLayerKey = SUBLAYER_KEY;
            sub.displayData.name = title.as_ptr() as *mut u16;
            sub.weight = 0xfff0;
            let mut pk = PROVIDER_KEY;
            sub.providerKey = &mut pk;
            let status = unsafe { FwpmSubLayerAdd0(h, &sub, null_mut()) };
            if status != FWP_E_ALREADY_EXISTS {
                step("WFP add sublayer", status)?;
            }
            // Idempotent: whatever is still under our provider goes first,
            // inside the same transaction as the new set.
            this.engine.delete_filters(PROVIDER_KEY)?;
            // ALE covers new/re-authorized flows. Transport filters also cover existing UDP
            // sockets and catch a DNS route changing after connection authorization.
            for (v6, layer, ale) in [
                (false, FWPM_LAYER_ALE_AUTH_CONNECT_V4, true),
                (true, FWPM_LAYER_ALE_AUTH_CONNECT_V6, true),
                (false, FWPM_LAYER_OUTBOUND_TRANSPORT_V4, false),
                (true, FWPM_LAYER_OUTBOUND_TRANSPORT_V6, false),
            ] {
                if !dns.is_empty() {
                    for protocol in [6, 17] {
                        let base = [
                            condition(FWPM_CONDITION_IP_PROTOCOL, u8_value(protocol)),
                            condition(FWPM_CONDITION_IP_REMOTE_PORT, u16_value(53)),
                        ];
                        for ip in dns.iter().filter(|ip| ip.is_ipv6() == v6) {
                            let mut bytes = FWP_BYTE_ARRAY16::default();
                            let value = match ip {
                                IpAddr::V4(a) => u32_value(u32::from_be_bytes(a.octets())),
                                IpAddr::V6(a) => {
                                    bytes.byteArray16 = a.octets();
                                    FWP_CONDITION_VALUE0 {
                                        r#type: FWP_BYTE_ARRAY16_TYPE,
                                        Anonymous: FWP_CONDITION_VALUE0_0 {
                                            byteArray16: &mut bytes,
                                        },
                                    }
                                }
                            };
                            let mut c = vec![
                                base[0],
                                base[1],
                                condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, value),
                                condition(FWPM_CONDITION_IP_LOCAL_INTERFACE, luid_value(&mut luid)),
                            ];
                            this.add(layer, &mut c, true, 15, &filter_name)?;
                        }
                        this.add(layer, &mut base.to_vec(), false, 14, &filter_name)?;
                    }
                }
                if full_tunnel && ale {
                    this.add(
                        layer,
                        &mut [condition(
                            FWPM_CONDITION_IP_LOCAL_INTERFACE,
                            luid_value(&mut luid),
                        )],
                        true,
                        5,
                        &filter_name,
                    )?;
                    let mut loopback = condition(
                        FWPM_CONDITION_FLAGS,
                        u32_value(FWP_CONDITION_FLAG_IS_LOOPBACK),
                    );
                    loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
                    this.add(layer, &mut [loopback], true, 5, &filter_name)?;
                    // Permit the service executable's outer encrypted UDP transport.
                    let mut app = null_mut();
                    let path = wide(&env::current_exe()?.to_string_lossy());
                    step("FwpmGetAppIdFromFileName0", unsafe {
                        FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app)
                    })?;
                    let permit = this.add(
                        layer,
                        &mut [
                            condition(
                                FWPM_CONDITION_ALE_APP_ID,
                                FWP_CONDITION_VALUE0 {
                                    r#type: FWP_BYTE_BLOB_TYPE,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app },
                                },
                            ),
                            condition(FWPM_CONDITION_IP_PROTOCOL, u8_value(17)),
                        ],
                        true,
                        5,
                        &filter_name,
                    );
                    unsafe {
                        FwpmFreeMemory0(&mut app as *mut _ as *mut *mut std::ffi::c_void);
                    }
                    permit?;
                    // Address acquisition and IPv6 neighbor discovery must continue.
                    this.add(
                        layer,
                        &mut [
                            condition(FWPM_CONDITION_IP_PROTOCOL, u8_value(17)),
                            condition(
                                FWPM_CONDITION_IP_LOCAL_PORT,
                                u16_value(if v6 { 546 } else { 68 }),
                            ),
                            condition(
                                FWPM_CONDITION_IP_REMOTE_PORT,
                                u16_value(if v6 { 547 } else { 67 }),
                            ),
                        ],
                        true,
                        5,
                        &filter_name,
                    )?;
                    if v6 {
                        this.add(
                            layer,
                            &mut [condition(FWPM_CONDITION_IP_PROTOCOL, u8_value(58))],
                            true,
                            5,
                            &filter_name,
                        )?;
                    }
                    this.add(layer, &mut [], false, 0, &filter_name)?;
                }
            }
            step("WFP commit transaction", unsafe {
                FwpmTransactionCommit0(h)
            })
        })();
        if result.is_err() {
            unsafe {
                FwpmTransactionAbort0(h);
            }
        }
        result?;
        info!("WFP policy active (dynamic session; removed automatically on exit)");
        Ok(Some(this))
    }

    /// Native "clear": drops a policy kept by `preserve` and removes stale
    /// objects of any version for this tunnel name.
    pub fn clear(name: &str) -> io::Result<()> {
        let preserved = PRESERVED.lock().remove(&name.to_lowercase());
        if let Some(policy) = preserved {
            policy.release()?;
        }
        Self::cleanup_stale(name);
        Ok(())
    }

    /// "abort" keeps enforcement until `clear` or process exit. It is still a
    /// dynamic session, so it can never outlive the process.
    pub fn preserve(name: &str, policy: Self) {
        PRESERVED.lock().insert(name.to_lowercase(), policy);
    }

    /// Stop enforcing: delete through a fresh handle (logged on failure), then
    /// close the dynamic session, which removes anything left.
    pub fn release(self) -> io::Result<()> {
        let result = Engine::open(false).and_then(|e| e.delete_objects(PROVIDER_KEY, SUBLAYER_KEY));
        drop(self);
        match result {
            Ok(n) => {
                info!("WFP policy removed ({n} filters)");
                Ok(())
            }
            Err(e) => {
                warn!("WFP explicit removal incomplete ({e}); dynamic session closed anyway");
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_key_is_stable_and_distinct_from_fixed_keys() {
        let a = legacy_key("NeoTokyo");
        assert!(same_guid(&a, &legacy_key("neotokyo")));
        assert!(!same_guid(&a, &legacy_key("Singapore")));
        assert!(!same_guid(&a, &PROVIDER_KEY) && !same_guid(&PROVIDER_KEY, &SUBLAYER_KEY));
    }

    // Real BFE regression test. Run elevated on Windows with:
    // cargo test --lib --no-default-features --features amnezia,native-windows,c-api \
    //   install_twice_never_accumulates -- --ignored
    // Uses a dynamic session: everything disappears when the test ends.
    #[test]
    #[ignore = "requires Windows Base Filtering Engine and administrator rights"]
    fn install_twice_never_accumulates() -> io::Result<()> {
        let dns = [IpAddr::from([9, 9, 9, 9])];
        let first = Firewall::install("wfp-regression", 1, &dns, false)?.unwrap();
        let count = Engine::open(false)?.delete_filters(PROVIDER_KEY)?;
        drop(first);
        let second = Firewall::install("wfp-regression", 1, &dns, false)?.unwrap();
        let again = Engine::open(false)?.delete_filters(PROVIDER_KEY)?;
        second.release().ok();
        assert_eq!(count, again);
        Ok(())
    }
}
