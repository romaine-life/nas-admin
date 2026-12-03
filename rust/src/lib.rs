//! nas-admin in Rust: the Go package's behaviour arrives here a part at a time, each part
//! compared with the Go before it lands (ATT-86, ATT-52). The Go package beside it stays until
//! its last Go user has converted.

#[cfg(test)]
mod tests {
    /// The crate builds and its tests run, so the repository's Rust checks have a crate
    /// to check before the first part lands.
    #[test]
    fn the_crate_builds() {}
}
