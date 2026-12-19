#cloud-config
# Ubuntu 24.04 autoinstall template for lab 2 servers (SOC-ELK01, SOC-SVC01, MK-WEB01).
# scripts/build-ubuntu-seed.py fills the __PLACEHOLDERS__ per host (see HOSTS there) and the
# password hash from ../.env (LAB_LINUX_PASSWORD). The generated ISO contains the hash: keep it local.
autoinstall:
  version: 1
  locale: en_US.UTF-8
  keyboard: {layout: us}
  timezone: Asia/Ho_Chi_Minh
  identity:
    hostname: __HOSTNAME__
    username: __USER__
    realname: Lab Admin
    password: "__PASSWORD_HASH__"
  ssh:
    install-server: true
    allow-pw: true
  network:
    version: 2
    ethernets:
      nic0:
        match: {macaddress: "__MAC__"}
        set-name: __IFNAME__
        addresses: [__ADDRESS__]
        routes: [{to: default, via: __GATEWAY__}]
        nameservers: {addresses: [1.1.1.1, 8.8.8.8]}
  storage:
    layout: {name: direct}
  packages: [__PACKAGES__]
  late-commands:
    - curtin in-target -- usermod -aG docker __USER__
    - curtin in-target -- systemctl enable docker
    # Automation (scripts/labssh.py) runs sudo non-interactively: no password on stdin, nothing to leak
    - echo '__USER__ ALL=(ALL) NOPASSWD:ALL' > /target/etc/sudoers.d/90-labadmin
    - chmod 440 /target/etc/sudoers.d/90-labadmin
__EXTRA_LATE__
  shutdown: poweroff
