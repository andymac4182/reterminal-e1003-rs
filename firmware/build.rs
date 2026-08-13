fn main() {
    println!("cargo:rerun-if-env-changed=E1003_WIFI_SSID");
    println!("cargo:rerun-if-env-changed=E1003_WIFI_PASSWORD");
    println!("cargo:rerun-if-env-changed=E1003_IT8951_RUN_HZ");
    embuild::espidf::sysenv::output();
}
