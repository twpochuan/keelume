use keelume_core::ports::VcsPort;
use std::path::Path;

type OpenVcs = fn(&Path) -> Box<dyn VcsPort>;

category_registry!(OpenVcs;
    "git" => git::open,
);
