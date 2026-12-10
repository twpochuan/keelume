// Each entry declares its module and binds a short name to a port implementation.
macro_rules! category_registry {
    ($entry:ty; $( $name:literal => $module:ident::$adapter:ident ),+ $(,)?) => {
        $(mod $module;)+
        pub(crate) fn registry(name: &str) -> Option<$entry> {
            match name {
                $($name => Some($module::$adapter),)+
                _ => None,
            }
        }
    }
}

pub(crate) mod render;
pub(crate) mod vcs;
