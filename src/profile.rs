use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Product {
    Cli,
    App,
}

impl std::fmt::Display for Product {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Cli => "cli",
            Self::App => "app",
        })
    }
}

#[derive(Debug)]
pub struct Profile {
    pub id: &'static str,
    pub product: Product,
    pub version: &'static str,
    pub original_sha256: &'static str,
    pub legacy_sha256: &'static str,
    pub size: usize,
    pub legacy_backup_name: &'static str,
}

pub const CLI: Profile = Profile {
    id: "windows-x64-cli-1.4.10",
    product: Product::Cli,
    version: "1.4.10",
    original_sha256: "fade3d94282b8c1b12a24e54ffa930183bd6f6ff7a73a90421fb0aab4d9402ba",
    legacy_sha256: "709fd2aac8c719576a42a66225b568819a483b7638f5d81bcb9709391fec5842",
    size: 210725528,
    legacy_backup_name: "agy.exe.unpatched-1.4.10-fade3d94282b.bak",
};
pub const APP: Profile = Profile {
    id: "windows-x64-app-2.28.0",
    product: Product::App,
    version: "2.28.0",
    original_sha256: "ac06e3d52d5333ca4be6b5c9c0a1ee248706fabd8b5767489535091748ad8b72",
    legacy_sha256: "aac5f668af6e7d1de520a50fe56233eef0e6ebcf13e420269de5ef71448a4d81",
    size: 182844416,
    legacy_backup_name: "language_server.exe.unpatched-2.28.0-ac06e3d52d53.bak",
};

pub fn get(product: Product) -> &'static Profile {
    match product {
        Product::Cli => &CLI,
        Product::App => &APP,
    }
}

pub fn find_by_id(id: &str) -> Option<&'static Profile> {
    [&CLI, &APP].into_iter().find(|p| p.id == id)
}
