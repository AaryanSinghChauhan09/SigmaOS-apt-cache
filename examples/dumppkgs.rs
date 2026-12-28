use sigmaos_apt_cache::cache;
fn main() {
    let path = std::env::args().nth(1).unwrap();
    let cfg = sigmaos_apt_cache::config::system_config();
    let c = cache::decode(&path, &cfg).unwrap();
    let mut out: Vec<String> = Vec::new();
    for p in c.all_pkgs() {
        let g = c.pkg_group(p);
        out.push(format!(
            "{}:{}",
            c.grp_name(g).unwrap_or(""),
            c.pkg_arch(p).unwrap_or("")
        ));
    }
    out.sort();
    for n in out {
        println!("{n}");
    }
}
