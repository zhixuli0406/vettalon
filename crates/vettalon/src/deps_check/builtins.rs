use std::collections::HashSet;

use crate::hunt::{Ecosystem, popular};

// Node v24 module.builtinModules and historical unprefixed compatibility entries.
pub(super) fn node_builtin(name: &str) -> bool {
    name.starts_with("node:") || include_str!("node-builtins.txt").lines().any(|n| n == name)
}

// Union of CPython 3.10 through 3.13 stdlib_module_names and legacy 3.8 and 3.9 names.
pub(super) fn python_stdlib(name: &str) -> bool {
    include_str!("python-stdlib.txt").lines().any(|n| n == name)
}

pub(super) fn python_distributions(name: &str) -> &'static [&'static str] {
    match name {
        "PIL" => &["pillow", "pillow-simd"],
        "cv2" => &[
            "opencv-python",
            "opencv-python-*",
            "opencv-contrib-python",
            "opencv-contrib-python-*",
        ],
        "yaml" => &["pyyaml", "ruamel-yaml"],
        "sklearn" => &["scikit-learn"],
        "bs4" => &["beautifulsoup4"],
        "dotenv" => &["python-dotenv"],
        "dateutil" => &["python-dateutil"],
        "jwt" => &["pyjwt"],
        "jose" => &["python-jose"],
        "Crypto" => &["pycryptodome", "pycrypto"],
        "Cryptodome" => &["pycryptodomex", "pycryptodome"],
        "OpenSSL" => &["pyopenssl"],
        "fitz" | "pymupdf" => &["pymupdf"],
        "docx" => &["python-docx"],
        "pptx" => &["python-pptx"],
        "dns" => &["dnspython"],
        "grpc" => &["grpcio"],
        "magic" => &["python-magic", "python-magic-bin"],
        "serial" => &["pyserial"],
        "usb" => &["pyusb"],
        "attr" => &["attrs"],
        "google" => &["protobuf", "google-*"],
        "gi" => &["pygobject"],
        "wx" => &["wxpython"],
        "MySQLdb" => &["mysqlclient"],
        "psycopg2" => &["psycopg2-binary"],
        "github" => &["pygithub"],
        "gitlab" => &["python-gitlab"],
        "discord" => &["discord-py", "py-cord"],
        "telegram" => &["python-telegram-bot"],
        "skimage" => &["scikit-image"],
        "jwt_auth" => &["django-rest-framework-simplejwt"],
        "rest_framework" => &["djangorestframework"],
        "dateparser" => &["dateparser"],
        "win32api" | "win32com" | "pythoncom" | "win32con" => &["pywin32"],
        "OpenGL" => &["pyopengl"],
        "sqlite_utils" => &["sqlite-utils"],
        _ => &[],
    }
}

pub(super) fn python_declared(name: &str, declared: &HashSet<String>) -> bool {
    declared.contains(&popular::normalize(Ecosystem::PyPi, name))
        || python_distributions(name).iter().any(|alt| {
            alt.strip_suffix('*').map_or_else(
                || declared.contains(*alt),
                |prefix| declared.iter().any(|p| p.starts_with(prefix)),
            )
        })
}
