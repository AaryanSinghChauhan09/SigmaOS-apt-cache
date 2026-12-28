fn main() {
    let cfg = sigmaos_apt_cache::config::system_config();
    let c = sigmaos_apt_cache::cache::decode("/var/cache/apt/pkgcache.bin", &cfg).unwrap();
    let groups = c.all_groups();
    for (i, g) in groups.iter().enumerate() {
        let n = c.grp_name(*g).unwrap_or("");
        if n == "libasound2"
            || n.starts_with("librust-cid")
            || n == "base-files"
            || n == "libghc-base-prof-4.18.2.1-8e81e"
        {
            eprintln!("pos {i}: {n} (grp {})", g);
        }
    }
    eprintln!("total groups {}", groups.len());
}
