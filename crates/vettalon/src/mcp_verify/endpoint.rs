#[cfg(any(unix, test))]
use std::path::Path;

#[cfg(unix)]
pub fn local_docker_endpoint_policy() -> Result<String, &'static str> {
    use std::os::unix::fs::FileTypeExt as _;

    let host = std::env::var("DOCKER_HOST");
    let context = std::env::var("DOCKER_CONTEXT");
    let read = |value| match value {
        Ok(text) => Ok(Some(text)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err("invalid Docker endpoint environment"),
    };
    let endpoint = endpoint_host(read(host)?.as_deref(), read(context)?.as_deref())?;
    let path = endpoint
        .strip_prefix("unix://")
        .ok_or("invalid Docker socket")?;
    if !std::fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket()) {
        return Err("local Docker socket is unavailable");
    }
    Ok(endpoint)
}

#[cfg(not(unix))]
pub fn local_docker_endpoint_policy() -> Result<String, &'static str> {
    Err("MCP verification requires a local Unix Docker socket")
}

#[cfg(any(unix, test))]
fn endpoint_host(host: Option<&str>, context: Option<&str>) -> Result<String, &'static str> {
    if !matches!(context, None | Some("" | "default")) {
        return Err("Docker context is not an approved local context");
    }
    let endpoint = host
        .filter(|host| !host.is_empty())
        .unwrap_or("unix:///var/run/docker.sock");
    validate_socket(endpoint)?;
    Ok(endpoint.to_owned())
}

#[cfg(any(unix, test))]
fn validate_socket(endpoint: &str) -> Result<(), &'static str> {
    let socket = endpoint
        .strip_prefix("unix://")
        .ok_or("remote Docker hosts are refused")?;
    if !socket.starts_with('/')
        || socket.starts_with("//")
        || socket.contains(['?', '#', '%', '\\'])
        || socket.chars().any(char::is_control)
        || Path::new(socket)
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err("Docker host must identify an absolute local Unix socket");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_unix_sockets_and_the_default_context_are_selected() {
        for host in [
            "tcp://127.0.0.1:2375",
            "ssh://example.com",
            "http://example.com",
            "https://example.com",
            "fd://0",
            "unix://host/socket",
            "unix:////share/socket",
            "unix:///var/run/../run/docker.sock",
            "unix:///var/run/docker.sock\r",
            "unix:///var/run/docker.sock\n",
        ] {
            assert!(endpoint_host(Some(host), None).is_err(), "{host:?}");
        }
        for context in ["desktop-linux", "remote"] {
            assert!(endpoint_host(Some("unix:///custom.sock"), Some(context)).is_err());
        }
        for context in [None, Some(""), Some("default")] {
            assert_eq!(
                endpoint_host(None, context).unwrap(),
                "unix:///var/run/docker.sock"
            );
            assert_eq!(
                endpoint_host(Some("unix:///custom.sock"), context).unwrap(),
                "unix:///custom.sock"
            );
        }
    }
}
