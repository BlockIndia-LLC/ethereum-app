//! The approver process: load (or make) the secret, start watching the touch
//! pad, then answer the front desk for ever.
use security_key::store::{self, Counter};
use security_key::u2f::{self, Key};
use security_key::{ipc, presence, VERSION};

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("u2f-approver {VERSION}, PID {}", xous::process::id());

    #[cfg(target_os = "xous")]
    let mut slots = store::Keystore::open();
    #[cfg(not(target_os = "xous"))]
    let mut slots = store::HostFile::open();
    #[cfg(target_os = "xous")]
    let keystore = if slots.sealed() {
        "holds the keystore's only connection"
    } else {
        "connected, but this keystore accepts other processes too"
    };
    #[cfg(not(target_os = "xous"))]
    let keystore = "emulator, the secret is in a host file";
    log::info!("keystore: {keystore}");

    let (secret, fresh) = store::load_or_create(&mut slots);
    let origin = if fresh { "made on this boot" } else { "loaded" };
    log::info!("secret {origin}");
    let counter = Counter::load(slots).expect("signature counter");
    let started_at = counter.value();

    #[cfg(target_os = "xous")]
    let presence = presence::Touch::new();
    #[cfg(not(target_os = "xous"))]
    let presence = presence::HostFile::new();
    let mut key = Key::new(secret, counter, presence);

    let (mut commands, mut signed) = (0u32, 0u32);
    ipc::serve(|kind, message| match kind {
        ipc::KIND_U2F => {
            commands += 1;
            let reply = key.apdu(message);
            // a register or authenticate command answered with data was signed
            if reply.len() > 2 && matches!(message.get(1), Some(1 | 2)) {
                signed += 1;
            }
            reply
        }
        ipc::KIND_STATUS => format!(
            "approver {VERSION}: keystore: {keystore}; secret {origin}; counter started at {started_at}; \
             {commands} commands, {signed} signed; pad: {}",
            key.probe()
        )
        .into_bytes(),
        _ => u2f::SW_INS_NOT_SUPPORTED.to_be_bytes().to_vec(),
    })
}
