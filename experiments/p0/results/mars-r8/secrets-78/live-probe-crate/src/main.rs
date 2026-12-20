// EvoRemote P0 round 8 (line A) — Mars LIVE probe of the EvoBuddy #78 Linux keyring
// backend. Standalone scratch probe, NOT product code and NOT part of either repo's
// build: it calls the exact crates EvoBuddy eb-api pins at PR#109 (keyring-core 1.1.0,
// zbus-secret-service-keyring-store 1.0.1, crypto-rust) against the REAL Secret
// Service on Mars (gnome-keyring on the session bus), mirroring:
//   * crates/eb-api/src/secrets.rs default_backend() Linux arm (Store::new())
//   * secret_key() physical key shape "{ns}:{name}" under SERVICE "dev.evobuddy.secrets"
// It stores RAW bytes through the backend seam; the product envelope (EVBS1 + backend
// tag + format_version) is covered by eb-api unit tests, not probed here.
// Entries use distinctive names and are deleted at the end; any leftover is reported.
use keyring_core::{CredentialStore, Entry, Error as KError};

const SERVICE: &str = "dev.evobuddy.secrets"; // same SERVICE as eb-api secrets.rs:41

fn kind_of(e: &KError) -> &'static str {
    match e {
        KError::NoEntry => "NoEntry",
        KError::NoStorageAccess(_) => "NoStorageAccess",
        KError::PlatformFailure(_) => "PlatformFailure",
        KError::TooLong(_, _) => "TooLong",
        KError::NotSupportedByStore(_) => "NotSupportedByStore",
        KError::BadEncoding(_) => "BadEncoding",
        KError::BadDataFormat(_, _) => "BadDataFormat",
        KError::BadStoreFormat(_) => "BadStoreFormat",
        KError::Invalid(_, _) => "Invalid",
        KError::Ambiguous(_) => "Ambiguous",
        KError::NoDefaultStore => "NoDefaultStore",
        _ => "Other",
    }
}

fn main() {
    println!("probe=p0r8-secrets-live-probe");
    println!("crates=keyring-core/1.1.0 zbus-secret-service-keyring-store/1.0.1(crypto-rust)");
    println!(
        "note=raw bytes via backend seam; product envelope (EVBS1/format_version) is unit-test territory"
    );

    // 1. default_backend() Linux arm equivalent: Store::new().
    //    Arc<Store> -> Arc<CredentialStore> unsized coercion, same as eb-api wiring.
    let store: std::sync::Arc<CredentialStore> = match zbus_secret_service_keyring_store::Store::new() {
        Ok(s) => {
            println!("store_new=ok (Secret Service reachable; default_backend would assemble)");
            s
        }
        Err(e) => {
            println!("store_new=err debug={e:?}");
            println!("default_backend_would=Unavailable (fail-closed, no plaintext fallback)");
            return;
        }
    };

    // 2. fresh entry: get before any set must be NoEntry (-> product NotFound).
    let ns1 = "p0r8ns1";
    let name = "live-probe";
    let key1 = format!("{ns1}:{name}"); // secret_key() shape
    let e1 = match Entry::new_in_store(&store, SERVICE, &key1) {
        Ok(e) => e,
        Err(err) => {
            println!("entry_new=err kind={} debug={err:?}", kind_of(&err));
            return;
        }
    };
    match e1.get_secret() {
        Err(err) => println!("get_before_set=err kind={} (expected NoEntry)", kind_of(&err)),
        Ok(_) => println!("get_before_set=UNEXPECTED_SUCCESS"),
    }

    // 3. set/get roundtrip on the real collection (locked collection -> NoStorageAccess,
    //    which the product maps to Locked: fail-closed, no plaintext fallback).
    let payload = b"P0R8-LIVE-SECRET-4410-do-not-keep";
    match e1.set_secret(payload) {
        Ok(()) => {
            println!("set_secret=ok (collection writable/unlocked)");
            match e1.get_secret() {
                Ok(got) => println!(
                    "get_after_set={} bytes match={}",
                    got.len(),
                    got.as_slice() == payload
                ),
                Err(err) => println!("get_after_set=err kind={} debug={err:?}", kind_of(&err)),
            }
        }
        Err(err) => println!(
            "set_secret=err kind={} debug={err:?} (locked/unavailable collection is a valid fail-closed outcome)",
            kind_of(&err)
        ),
    }

    // 4. namespace-shape observation: a second physical key (different ns prefix, same
    //    SERVICE) must not see ns1's value. This is the physical substrate of the
    //    product's RPC-layer namespace isolation (the product guarantee itself is at
    //    the RPC layer and is covered by eb-api unit tests).
    let ns2 = "p0r8ns2";
    let key2 = format!("{ns2}:{name}");
    match Entry::new_in_store(&store, SERVICE, &key2) {
        Ok(e2) => match e2.get_secret() {
            Err(err) => println!("cross_ns_get=err kind={} (expected NoEntry)", kind_of(&err)),
            Ok(got) => println!(
                "cross_ns_get=UNEXPECTED {} bytes (matches ns1={})",
                got.len(),
                got.as_slice() == payload
            ),
        },
        Err(err) => println!("cross_ns_entry_new=err kind={}", kind_of(&err)),
    }

    // 5. cleanup + verify: both entries deleted, then NoEntry again.
    match e1.delete_credential() {
        Ok(()) => println!("cleanup_ns1=ok"),
        Err(err) => println!("cleanup_ns1=err kind={} debug={err:?}", kind_of(&err)),
    }
    if let Ok(e2) = Entry::new_in_store(&store, SERVICE, &key2) {
        match e2.delete_credential() {
            Ok(()) => println!("cleanup_ns2=ok (ns2 entry may not exist)"),
            Err(err) => println!("cleanup_ns2=err kind={} (NoEntry = nothing to clean)", kind_of(&err)),
        }
    }
    match Entry::new_in_store(&store, SERVICE, &key1).and_then(|e| e.get_secret()) {
        Err(KError::NoEntry) => println!("post_cleanup_get_ns1=NoEntry (clean)"),
        Err(err) => println!("post_cleanup_get_ns1=err kind={}", kind_of(&err)),
        Ok(_) => println!("post_cleanup_get_ns1=UNEXPECTED_SECRET_REMAINS"),
    }
}
