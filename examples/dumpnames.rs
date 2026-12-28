use sigmaos_apt_cache::cache;
fn main() {
    let path = std::env::args().nth(1).unwrap();
    let cfg = sigmaos_apt_cache::config::system_config();
    let c = cache::decode(&path, &cfg).unwrap();
    let mut names: Vec<String> = c
        .all_groups()
        .iter()
        .map(|&g| c.grp_name(g).unwrap_or("").to_string())
        .collect();
    names.sort();
    names.dedup();
    for n in names {
        println!("{n}");
    }
}
