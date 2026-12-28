fn main() {
    #[cfg(windows)]
    {
        if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
            let profile = std::env::var("PROFILE").unwrap_or_default();
            let exec_level = if profile == "release" {
                "requireAdministrator"
            } else {
                "asInvoker"
            };

            let pkg_version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".into());
            let core_ver = pkg_version.split('-').next().unwrap_or("0.1.0");
            let mut parts = core_ver.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
            let asm_version = format!(
                "{}.{}.{}.0",
                parts.next().unwrap_or(0),
                parts.next().unwrap_or(0),
                parts.next().unwrap_or(0),
            );

            let mut res = winresource::WindowsResource::new();
            res.set_icon("assets/helmx.ico");
            res.set("ProductName", "HelmX");
            res.set("FileDescription", "HelmX - Rule-based proxy router");
            res.set("InternalName", "HelmX");
            res.set("OriginalFilename", "HelmX.exe");
            res.set_manifest(&format!(
                r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{asm_version}" processorArchitecture="*" name="HelmX" type="win32"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="{exec_level}" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>"#
            ));

            res.compile().expect("failed to compile Windows resources");
        }
    }

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/helmx.ico");
}
