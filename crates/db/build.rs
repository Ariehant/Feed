//! `sqlx::migrate!` embeds the directory at compile time, but cargo does not
//! notice a newly added file unless told to watch for it.

fn main() {
    println!("cargo::rerun-if-changed=migrations");
}
