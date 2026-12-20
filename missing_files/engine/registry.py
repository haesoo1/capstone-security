"""check_id -> 함수 허용 목록. JSON의 check_id 문자열은 여기 등록된 함수만 가리킨다.
JSON 문자열이나 사용자 입력을 eval/exec 하지 않는다."""
from engine.checks import account, file_perm, logging_audit, network, service, ssh

CHECK_REGISTRY = {
    "chk_password_max_days": account.chk_password_max_days,
    "chk_password_quality": account.chk_password_quality,
    "chk_faillock": account.chk_faillock,
    "chk_empty_password": account.chk_empty_password,
    "chk_uid_zero": account.chk_uid_zero,

    "chk_etc_passwd_perm": file_perm.chk_etc_passwd_perm,
    "chk_etc_shadow_perm": file_perm.chk_etc_shadow_perm,
    "chk_unowned_files": file_perm.chk_unowned_files,
    "chk_world_writable": file_perm.chk_world_writable,

    "chk_ssh_permit_root_login": ssh.chk_ssh_permit_root_login,
    "chk_ssh_permit_empty_passwords": ssh.chk_ssh_permit_empty_passwords,
    "chk_ssh_max_auth_tries": ssh.chk_ssh_max_auth_tries,
    "chk_ssh_client_alive": ssh.chk_ssh_client_alive,
    "chk_sshd_config_perm": ssh.chk_sshd_config_perm,

    "chk_plaintext_clients": service.chk_plaintext_clients,
    "chk_unapproved_server_services": service.chk_unapproved_server_services,
    "chk_gui_packages": service.chk_gui_packages,

    "chk_rsyslog": logging_audit.chk_rsyslog,
    "chk_logfile_perm": logging_audit.chk_logfile_perm,
    "chk_auditd": logging_audit.chk_auditd,
    "chk_logrotate": logging_audit.chk_logrotate,

    "chk_ufw": network.chk_ufw,
    "chk_ip_forward_icmp": network.chk_ip_forward_icmp,
    "chk_aslr": network.chk_aslr,
    "chk_cron_at_access": network.chk_cron_at_access,
}


def get_check_function(check_id: str):
    fn = CHECK_REGISTRY.get(check_id)
    if fn is None:
        raise KeyError(f"허용 목록에 없는 check_id: {check_id}")
    return fn
