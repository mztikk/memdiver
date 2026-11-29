//! Wine/Proton process discovery through the public façade.
#![allow(missing_docs, unreachable_pub)]

mod common;

use memdiver::discover_wine_processes;

#[test]
fn discovery_finds_the_fixture_and_verifies_the_open() {
    let fixture = common::Fixture::spawn_unique();
    let names = vec![fixture.name()];
    #[cfg(target_os = "linux")]
    {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut found = None;
        while Instant::now() < deadline {
            if let Ok(images) = discover_wine_processes(&names) {
                found = images
                    .into_iter()
                    .find(|image| image.pid == fixture.process.pid());
            }
            if found.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let image = found.expect("the fixture was not discovered");
        assert_eq!(image.pid, fixture.process.pid());
        assert!(
            image.start_time.is_some(),
            "discovery must capture the identity"
        );
        // The opened handle verifies against the captured identity and name.
        let opened = image.open_verified().expect("verified open");
        assert_eq!(opened.pid(), fixture.process.pid());
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert!(matches!(
            discover_wine_processes(&names),
            Err(memdiver::Error::Unsupported { .. })
        ));
    }
}
