#!/bin/bash
# 실습 VM 전용 - CIS 권고에 따른 조치(시나리오 C). 격리된 랩 VM에서만 실행.
# SSH는 키 인증을 쓰므로 PermitRootLogin 등을 조여도 labadmin 키 접속에는 영향 없음.
set -e

# SRV-ACC-01: PASS_MAX_DAYS
sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t365/' /etc/login.defs

# SRV-ACC-02: pwquality minlen >= 14
echo "minlen = 14" | sudo tee /etc/security/pwquality.conf > /dev/null

# SRV-ACC-03: faillock deny/unlock_time
sudo tee -a /etc/security/faillock.conf > /dev/null <<'EOF'
deny = 5
unlock_time = 900
EOF

# SRV-ACC-04: remove nullok from PAM (common-auth)
sudo sed -i 's/\bnullok\b//g' /etc/pam.d/common-auth

# SRV-SSH-01/03/04/05: sshd_config 강화
sudo tee -a /etc/ssh/sshd_config.d/99-cis-hardening.conf > /dev/null <<'EOF'
PermitRootLogin no
MaxAuthTries 4
ClientAliveInterval 300
ClientAliveCountMax 3
EOF
sudo chmod 600 /etc/ssh/sshd_config
sudo chmod 600 /etc/ssh/sshd_config.d/99-cis-hardening.conf
sudo sshd -t   # 설정 문법 검증 - 오류 있으면 여기서 멈춰 재시작을 막음(접속 끊김 방지)
sudo systemctl restart sshd

# SRV-SVC-01: remove telnet
sudo apt-get remove -y telnetd telnet 2>/dev/null || sudo apt-get remove -y telnet

# SRV-NET-02: sysctl 네트워크 하드닝
sudo tee /etc/sysctl.d/98-cis-network.conf > /dev/null <<'EOF'
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
EOF
sudo sysctl -p /etc/sysctl.d/98-cis-network.conf

# SRV-NET-01: ufw 활성화 (SSH 접속 유지가 최우선 — 반드시 허용 규칙을 먼저 걸고 활성화)
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow out 53
sudo ufw allow out 80/tcp
sudo ufw allow out 443/tcp
sudo ufw allow out 22/tcp
sudo ufw default deny incoming
sudo ufw default deny outgoing
sudo ufw --force enable

# SRV-NET-04: crontab 권한
sudo chmod 600 /etc/crontab
sudo chown root:root /etc/crontab

# SRV-LOG-03: auditd 설치
sudo apt-get install -y auditd audispd-plugins
sudo systemctl enable --now auditd

echo CIS_REMEDIATION_APPLIED
