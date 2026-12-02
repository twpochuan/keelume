#![allow(dead_code, unused_macros)]

mod production {
    pub fn sink() {}
}

pub fn ordinary_root() {
    production::sink();
    #[cfg(test)]
    tests::helper();
}

#[cfg(not(user_macro))]
fn main() {
    ordinary_root();
    #[cfg(test)]
    tests::helper();
}

macro_rules! ordinary_main {
    () => {
        fn main() {
            ordinary_root();
            #[cfg(test)]
            tests::helper();
        }
    };
}
#[cfg(user_macro)]
ordinary_main!();

#[cfg(test)]
mod tests {
    pub fn helper() {}
    #[test]
    fn actual_test() {
        super::production::sink();
    }
}
