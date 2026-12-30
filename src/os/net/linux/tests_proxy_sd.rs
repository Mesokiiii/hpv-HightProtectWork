//! Cross-platform unit tests for Linux proxy guard and `sd_notify` validation.

use super::{
    format_sd_status, gsettings_reset_command, sd_notify, sd_notify_ready, sd_notify_status,
    sd_notify_stopping, sd_notify_watchdog, LinuxProxyGuard, LinuxProxyPlan,
};
use crate::os::net::OsNetError;

#[test]
fn linux_proxy_plan_and_sd_notify_validate_safely() {
    let plan = LinuxProxyPlan {
        http_proxy: Some("http://127.0.0.1:10809".into()),
        https_proxy: Some("http://[::1]:10809".into()),
        socks_proxy: Some("socks5://127.0.0.1:10808".into()),
        no_proxy: "localhost,127.0.0.1,::1".into(),
    };
    assert!(plan.render_env_exports().contains("export http_proxy='http://127.0.0.1:10809'"));
    let cmds = plan.gsettings_commands();
    assert!(cmds.iter().any(|c| c.as_slice() == ["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"]));
    assert!(cmds.iter().any(|c| c.as_slice() == ["gsettings", "set", "org.gnome.system.proxy.https", "host", "::1"]));
    let mut guard = LinuxProxyGuard::activate(&plan, true).expect("dry-run proxy guard");
    assert!(guard.is_active() && guard.is_dry_run());
    guard.restore().expect("restore");
    assert!(!guard.is_active());
    assert_eq!(LinuxProxyPlan::default().gsettings_commands(), vec![gsettings_reset_command()]);

    for url in ["http://127.0.0.1:8080;id", "http://user@127.0.0.1:8080", "http://127.0.0.1: 8080"] {
        let bad = LinuxProxyPlan { http_proxy: Some(url.into()), ..Default::default() };
        assert!(matches!(bad.validate(), Err(OsNetError::InvalidInput(_))));
        assert!(bad.render_env_exports().is_empty());
    }
    for np in ["a b", "user@host"] {
        assert!(matches!((LinuxProxyPlan { no_proxy: np.into(), ..Default::default() }).validate(), Err(OsNetError::InvalidInput(_))));
    }
    assert!(matches!(sd_notify("READY=1\n"), Err(OsNetError::InvalidInput(_))));
    assert!(matches!(sd_notify("READY=1\r"), Err(OsNetError::InvalidInput(_))));
    assert_eq!(format_sd_status("Tunnel active").unwrap(), "STATUS=Tunnel active");
    assert!(matches!(format_sd_status("bad\nline"), Err(OsNetError::InvalidInput(_))));
    assert!(matches!(sd_notify(""), Err(OsNetError::InvalidInput(_))));
    assert!(matches!(sd_notify("READY=1\0"), Err(OsNetError::InvalidInput(_))));
    if std::env::var_os("NOTIFY_SOCKET").is_none() {
        assert!(!sd_notify_ready().unwrap() && !sd_notify_status("ok").unwrap());
        assert!(!sd_notify_watchdog().unwrap() && !sd_notify_stopping().unwrap());
    }
}
