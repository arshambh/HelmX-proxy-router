fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let profile = std::env::var("PROFILE").unwrap_or_default();
        let exec_level = if profile == "release" {
            "requireAdministrator"
        } else {
            "asInvoker"
        };

        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/helmx.ico");
        res.set("ProductName", "Helmx");
        res.set("FileDescription", "Helmx - Rule-based Windows proxy router");
        res.set("InternalName", "helmx");
        res.set("OriginalFilename", "helmx.exe");
        res.set_manifest(&format!(
            r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="0.1.0.0" processorArchitecture="*" name="Helmx" type="win32"/>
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
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/helmx.ico");
}
