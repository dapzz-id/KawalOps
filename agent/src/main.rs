#[cfg(target_os = "linux")]
mod transport;

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result: Result<(), Box<dyn std::error::Error>> = match arguments.as_slice() {
        [action, kind] if action == "--installer-template" => match kind.as_str() {
            "nginx-validate" => {
                print!("{}", include_str!("../installer/kawalops-nginx-validate.service"));
                Ok(())
            }
            "nginx-polkit" => {
                print!("{}", include_str!("../installer/kawalops-nginx-remediation.rules"));
                Ok(())
            }
            "managed-ssh-install" => {
                print!("{}", include_str!("../installer/kawalops-managed-ssh-install.sh"));
                Ok(())
            }
            "managed-ssh-prompt-script" => {
                print!("{}", transport::retirement::SSH_PROMPT_SCRIPT);
                Ok(())
            }
            "managed-ssh-prompt-conf" => {
                print!("{}", transport::retirement::SSH_PROMPT_CONFIG);
                Ok(())
            }
            "managed-ssh-socket" => {
                print!("{}", include_str!("../installer/kawalops-ssh-issuer.socket"));
                Ok(())
            }
            "managed-ssh-service" => {
                print!("{}", include_str!("../installer/kawalops-ssh-issuer@.service"));
                Ok(())
            }
            "retirement-unit" => {
                print!("{}", transport::retirement::UNIT_CONTENT);
                Ok(())
            }
            "retirement-polkit" => {
                print!("{}", transport::retirement::POLICY_CONTENT);
                Ok(())
            }
            _ => Err("Unknown installer template".into()),
        },
        [action] if action == "--run-retirement" => transport::retirement::run().await,
        [action, tenant, agent] if action == "--check-local-identity" => {
            transport::check_local_identity(tenant, agent)
        }
        [action, hostname, port] if action == "--prepare-nginx-origin" => match port.parse() {
            Ok(port) => kawalops_agent::remediation::nginx_clickjacking::local::prepare_origin(
                hostname, port,
            )
            .map_err(Into::into),
            Err(error) => Err(error.into()),
        },
        [action] if action == "--managed-ssh-identity" => transport::print_managed_ssh_identity(),
        [action] if action == "--managed-ssh-issuer" => kawalops_agent::managed_ssh::serve_local_request(),
        _ => transport::run().await,
    };
    if let Err(error) = result {
        eprintln!("kawalops-agent: {error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("kawalops-agent requires Linux");
    std::process::ExitCode::FAILURE
}
