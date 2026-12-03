//go:build linux

package incus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	incus "github.com/lxc/incus/v6/client"
	"github.com/lxc/incus/v6/shared/api"
	"gorm.io/gorm"

	"runman-agent/db"
	"runman-agent/manager"
	"runman-agent/proto/agent"
)

const (
	SocketPath         = "/var/lib/incus/unix.socket"
	IncusBridge        = "incusbr0"
	DefaultAlpineImage = "alpine/3.24/cloud"
	MirrorAlpineImage  = "alpine/3.24"
	// Bump this when the Alpine ready-image security baseline changes so hosts
	// stop reusing older cached aliases that may contain vulnerable packages.
	alpineReadyImageRevision  = "ready-security-v1"
	alpineOpenSSHFixedVersion = "10.3_p1-r2"
	IPv4Resolver              = "1.1.1.1"
	IPv6Resolver              = "2606:4700:4700::1111"
	IPv6ResolverBackup        = "2001:4860:4860::8888"
)

type Manager struct {
	client              incus.InstanceServer
	connectProvisioning func(context.Context) (incus.InstanceServer, error)
	db                  *db.DB
	ipv6Mode            string
	ipv6Subnet          string
	ipv6Addr            string
	ipv6Iface           string
	// 每个容器分配的 IPv6 数量（非 /64 网段精细化分配，默认 1）
	ipv6Alloc int
	// 自定义 alpine 基础镜像别名（结合 podcctv/alpine-base 等定制镜像）
	alpineBase string
	// 私有镜像服务器（simplestreams）基址；非空时运行时构建镜像优先从此拉取
	imageMirror string
	// 欢迎页 / SSH 登录横幅
	bannerPreset string
	bannerText   string
	// 纯 IPv6 容器开关：开启后容器不分配 IPv4，仅配置静态 IPv6
	ipv6Only      bool
	imageBuilds   sync.Map
	mu            sync.Mutex // Serializes IP reservations and inventory maintenance.
	instanceMu    sync.Mutex
	instanceLocks map[string]*instanceMutex

	// OnDeleted removes traffic and network state while the instance name is
	// still reserved, including when the original request has already returned.
	OnDeleted func(context.Context, string)
}

func New(database *db.DB, ipv6Mode, ipv6Subnet, ipv6Addr, ipv6Iface, bannerPreset, bannerText string, ipv6Alloc int, alpineBase string, ipv6Only bool, imageMirror string) (*Manager, error) {
	c, err := incus.ConnectIncusUnix(SocketPath, nil)
	if err != nil {
		return nil, fmt.Errorf("connect to incus: %w", err)
	}

	if ipv6Alloc <= 0 {
		ipv6Alloc = 1
	}
	if ipv6Alloc > 15 {
		return nil, fmt.Errorf("incus_ipv6_alloc must be between 1 and 15")
	}

	return &Manager{
		client:              c,
		connectProvisioning: connectLifecycle,
		db:                  database,
		ipv6Mode:            ipv6Mode,
		ipv6Subnet:          ipv6Subnet,
		ipv6Addr:            ipv6Addr,
		ipv6Iface:           ipv6Iface,
		ipv6Alloc:           ipv6Alloc,
		alpineBase:          alpineBase,
		imageMirror:         imageMirror,
		bannerPreset:        bannerPreset,
		bannerText:          bannerText,
		ipv6Only:            ipv6Only,
	}, nil
}

type instanceMutex struct {
	mu   sync.Mutex
	refs int
}

func (m *Manager) lockInstance(name string, wait bool) func() {
	m.instanceMu.Lock()
	if m.instanceLocks == nil {
		m.instanceLocks = make(map[string]*instanceMutex)
	}
	entry := m.instanceLocks[name]
	if entry == nil {
		entry = &instanceMutex{}
		m.instanceLocks[name] = entry
	}
	entry.refs++
	m.instanceMu.Unlock()

	release := func() {
		m.instanceMu.Lock()
		defer m.instanceMu.Unlock()
		entry.refs--
		if entry.refs == 0 {
			delete(m.instanceLocks, name)
		}
	}
	if wait {
		entry.mu.Lock()
	} else if !entry.mu.TryLock() {
		release()
		return nil
	}
	return func() {
		entry.mu.Unlock()
		release()
	}
}

func (m *Manager) checkPendingRemoval(name string) error {
	task, err := m.db.GetIncusRemoval(name)
	if err != nil {
		return fmt.Errorf("read Incus deletion task for %s: %w", name, err)
	}
	if task != nil {
		return fmt.Errorf("Incus instance %s has a pending deletion (%s, operation %q)", name, task.Phase, task.OperationID)
	}
	return nil
}

func (m *Manager) CreateVM(ctx context.Context, req *agent.CmdCreateVM) error {
	unlock := m.lockInstance(req.VmId, false)
	if unlock == nil {
		return fmt.Errorf("Incus instance %s already has a Runman operation in progress", req.VmId)
	}
	defer unlock()
	if err := m.checkPendingRemoval(req.VmId); err != nil {
		return err
	}
	if err := m.checkInstanceNameAvailable(ctx, req.VmId); err != nil {
		return err
	}
	imageSource, err := m.readyInstanceSource(ctx, req.OsImage)
	if err != nil {
		return err
	}
	return m.createVM(ctx, req, imageSource)
}

func (m *Manager) DeleteVM(ctx context.Context, vmID string) error {
	unlock := m.lockInstance(vmID, true)
	defer unlock()
	return m.runRemoval(ctx, vmID, false, false)
}

func (m *Manager) StartVM(ctx context.Context, vmID string) error {
	unlock := m.lockInstance(vmID, true)
	defer unlock()
	if err := m.checkPendingRemoval(vmID); err != nil {
		return err
	}
	return m.startVM(ctx, vmID)
}

func (m *Manager) StopVM(ctx context.Context, vmID string, force bool) error {
	unlock := m.lockInstance(vmID, true)
	defer unlock()
	if err := m.checkPendingRemoval(vmID); err != nil {
		return err
	}
	return m.stopVM(ctx, vmID, force)
}

func (m *Manager) RestartVM(ctx context.Context, vmID string) error {
	unlock := m.lockInstance(vmID, true)
	defer unlock()
	if err := m.checkPendingRemoval(vmID); err != nil {
		return err
	}
	return m.restartVM(ctx, vmID)
}

func (m *Manager) ReinstallVM(ctx context.Context, req *agent.CmdReinstallVM) error {
	unlock := m.lockInstance(req.VmId, false)
	if unlock == nil {
		return fmt.Errorf("Incus instance %s already has a Runman operation in progress", req.VmId)
	}
	defer unlock()
	imageSource, err := m.readyInstanceSource(ctx, req.OsImage)
	if err != nil {
		return err
	}
	if err := m.runRemoval(ctx, req.VmId, false, true); err != nil {
		return fmt.Errorf("clean up previous instance: %w", err)
	}
	return m.createVM(ctx, &agent.CmdCreateVM{
		VmId:          req.VmId,
		OsImage:       req.OsImage,
		RootPassword:  req.RootPassword,
		Cpu:           req.Cpu,
		RamMb:         req.RamMb,
		DiskGb:        req.DiskGb,
		BandwidthMbps: req.BandwidthMbps,
	}, imageSource)
}

// --- 内部方法（不带锁） ---

func (m *Manager) createVM(ctx context.Context, req *agent.CmdCreateVM, imageSource api.InstanceSource) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	client, err := m.connectProvisioning(ctx)
	if err != nil {
		return fmt.Errorf("connect for Incus create of %s: %w", req.VmId, err)
	}
	defer client.Disconnect()

	// 限制最低配置：CPU 1核，内存 128MB，磁盘 1GB
	if req.Cpu < 1 {
		req.Cpu = 1
	}
	if req.RamMb < 128 {
		req.RamMb = 128
	}
	if req.DiskGb < 1 {
		req.DiskGb = 1
	}

	if err := checkLifecycleOperations(client, req.VmId); err != nil {
		return err
	}
	if err := requireAbsentInstance(client, req.VmId); err != nil {
		return err
	}
	network, err := m.reserveIncusNetwork(req.VmId, req.OsImage)
	if err != nil {
		return err
	}

	ipv4 := network.IPv4
	var ipv6s []string
	if network.IPv6s != "" {
		ipv6s = strings.Split(network.IPv6s, ",")
	}
	hasV6 := len(ipv6s) != 0

	// 计算掩码以便在 cloud-init 中使用
	ipv6Mask := "64"
	if prefix, err := netip.ParsePrefix(m.ipv6Subnet); err == nil {
		ipv6Mask = fmt.Sprintf("%d", prefix.Bits())
	}
	gw6 := m.ipv6Gateway()

	// ready 镜像已预装软件包并配置好 sshd（CI 预构建或 ensureReadyImage 构建），
	// 实例级 cloud-init 只负责密码与网络，避免开机时的装包/服务操作
	userData := fmt.Sprintf(`#cloud-config
ssh_pwauth: true
disable_root: false
chpasswd:
  list: |
    root:%s
  expire: false
`, req.RootPassword)

	if req.OsImage == "alpine" {
		netConf := `      auto lo
      iface lo inet loopback

      auto eth0
`
		if ipv4 != "" {
			// 纯 IPv6 容器无 IPv4，DNS 改用 IPv6 公共解析器
			dns := "1.1.1.1"
			if m.ipv6Only {
				dns = "2606:4700:4700::1111"
			}
			netConf += fmt.Sprintf(`      iface eth0 inet static
        address %s
        netmask 255.255.240.0
        gateway 10.91.0.1
        dns-nameservers %s
`, ipv4, dns)
		} else {
			// 纯 IPv6 容器：仅保留 loopback 与 eth0 声明，不配置 IPv4
			netConf += `      # IPv6-only container: no IPv4 configured
`
		}

		if hasV6 {
			for i, a := range ipv6s {
				if i == 0 {
					netConf += fmt.Sprintf(`
      iface eth0 inet6 static
        address %s
        netmask %s
        gateway %s
`, a, ipv6Mask, gw6)
				} else {
					netConf += fmt.Sprintf(`
      iface eth0 inet6 static
        address %s
        netmask %s
`, a, ipv6Mask)
				}
			}
		}

		userData += fmt.Sprintf(`
write_files:
  - path: /etc/network/interfaces
    content: |
%s`, netConf)
	} else {
		networkConf := `      [Match]
      Name=eth0

      [Network]
`
		if ipv4 != "" {
			// 纯 IPv6 容器无 IPv4，DNS 改用 IPv6 公共解析器
			dns := "1.1.1.1"
			if m.ipv6Only {
				dns = "2606:4700:4700::1111"
			}
			networkConf += fmt.Sprintf(`      DNS=%s

      [Address]
      Address=%s/20

      [Route]
      Gateway=10.91.0.1
`, dns, ipv4)
		} else {
			// 纯 IPv6 容器：仅配置 IPv6 DNS，不配置 IPv4 地址与网关
			networkConf += `      DNS=2606:4700:4700::1111

`
		}

		if hasV6 {
			for i, a := range ipv6s {
				if i == 0 {
					networkConf += fmt.Sprintf(`
      [Address]
      Address=%s/%s

      [Route]
      Gateway=%s
`, a, ipv6Mask, gw6)
				} else {
					networkConf += fmt.Sprintf(`
      [Address]
      Address=%s/%s
`, a, ipv6Mask)
				}
			}
		}

		userData += fmt.Sprintf(`
write_files:
  - path: /etc/systemd/network/10-eth0.network
    content: |
%s  - path: /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
    content: |
      network: {config: disabled}
`, networkConf)
	}

	// 自定义欢迎页 / SSH 登录横幅：写入 motd（登录后）与 issue.net（登录前），
	// 并通过 sshd drop-in 启用 Banner；同时为所有镜像（含自定义 alpine-base）
	// 强制开启 root 密码登录，避免定制镜像缺少该配置导致 SSH 密码登录失败。
	banner := m.bannerContent()
	if banner != "" {
		bannerEsc := indentLines(banner, "      ")
		userData += fmt.Sprintf(`
  - path: /etc/motd
    content: |
%s
  - path: /etc/issue.net
    content: |
%s
  - path: /etc/ssh/sshd_config.d/99-runman.conf
    content: |
      PermitRootLogin yes
      PasswordAuthentication yes
      Banner /etc/issue.net
`, bannerEsc, bannerEsc)
	} else {
		// 即便不显示横幅，也确保容器支持 SSH 用户密码登录
		userData += `
  - path: /etc/ssh/sshd_config.d/99-runman.conf
    content: |
      PermitRootLogin yes
      PasswordAuthentication yes
`
	}

	userData += "runcmd:\n"
	if req.OsImage == "alpine" {
		userData += "  - rc-update add networking boot\n"
		userData += "  - ifdown eth0 || true\n"
		userData += "  - ifup eth0 || true\n"
	} else {
		userData += "  - rm -f /etc/systemd/network/10-cloud-init-*.network /run/systemd/network/10-cloud-init-*.network || true\n"
		userData += "  - systemctl restart systemd-networkd || true\n"
	}
	// 强制把密码登录策略同步进主 sshd_config（部分基础镜像未 Include drop-in 目录）
	if banner != "" {
		userData += `  - sed -i 's/^#\?Banner.*/Banner \/etc\/issue.net/' /etc/ssh/sshd_config
  - sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
  - sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
`
	} else {
		userData += `  - sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
  - sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
`
	}

	// 本地毫秒级守护：新 ready 镜像已烤入 sshd 自启，此处仅兼容旧版构建的 ready 镜像
	userData += `  - [ sh, -c, "rc-update add sshd default 2>/dev/null || systemctl enable ssh 2>/dev/null || true" ]
  - [ sh, -c, "rc-service sshd start 2>/dev/null || systemctl start ssh 2>/dev/null || true" ]
`

	config := map[string]string{
		"limits.cpu":           fmt.Sprintf("%d", req.Cpu),
		"limits.memory":        fmt.Sprintf("%dMB", req.RamMb),
		"cloud-init.user-data": userData,
	}

	nic := map[string]string{
		"type":    "nic",
		"network": IncusBridge,
	}
	// Incus 6.x 要求 ipv4.address=none 与 security.ipv4_filtering 同时使用。
	// 过滤也能阻止容器伪造 IPv4 源地址，确保纯 IPv6 模式不会旁路获得 IPv4。
	if m.ipv6Only || ipv4 == "" {
		nic["ipv4.address"] = "none"
		nic["security.ipv4_filtering"] = "true"
	} else {
		nic["ipv4.address"] = ipv4
		nic["security.ipv4_filtering"] = "true"
	}

	// 应用带宽限速
	if req.BandwidthMbps > 0 {
		bandwidth := fmt.Sprintf("%dMbit", req.BandwidthMbps)
		nic["limits.ingress"] = bandwidth
		nic["limits.egress"] = bandwidth
	}

	devices := map[string]map[string]string{
		"root": {
			"type": "disk",
			"path": "/",
			"pool": "default",
			"size": fmt.Sprintf("%dGiB", req.DiskGb),
		},
		"eth0": nic,
	}

	op, err := client.CreateInstance(api.InstancesPost{
		Name:   req.VmId,
		Type:   api.InstanceTypeContainer,
		Source: imageSource,
		InstancePut: api.InstancePut{
			Profiles: []string{}, // 禁用 default profile，避免配置冲突
			Config:   config,
			Devices:  devices,
		},
	})
	if err != nil {
		return fmt.Errorf("create instance: %w", err)
	}

	if err := waitLifecycleOperation(client, op.Get().ID, req.VmId, "create"); err != nil {
		return err
	}

	if err := checkLifecycleOperations(client, req.VmId); err != nil {
		return err
	}
	if err := submitInstanceState(client, req.VmId, api.InstanceStatePut{Action: "start"}); err != nil {
		return err
	}
	// Not every custom Incus image ships cloud-init (including lightweight
	// Alpine images). Apply the same credentials and network configuration
	// through the Incus agent after boot so IPv6-only instances are usable
	// regardless of image cloud-init support.
	if err := m.configureRunningInstance(ctx, client, req.VmId, req.OsImage, req.RootPassword, ipv4, ipv6s, ipv6Mask, gw6); err != nil {
		// A guest command may still be running after its response is lost.
		// Keep the instance and its IP reservation for an explicit retry.
		return fmt.Errorf("configure running instance: %w", err)
	}

	bizConf, err := m.db.GetVMConfig(req.VmId)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("read registration for %s: %w", req.VmId, err)
	}
	if bizConf == nil {
		bizConf = &db.VMConfig{VMID: req.VmId}
	}
	bizConf.CPU = int(req.Cpu)
	bizConf.MemoryMB = req.RamMb
	bizConf.DiskGB = req.DiskGb
	bizConf.Image = req.OsImage
	bizConf.BandwidthMbps = int(req.BandwidthMbps)
	bizConf.Status = "running"
	return m.db.SaveVMConfig(bizConf)
}

func (m *Manager) reserveIncusNetwork(name, image string) (*db.IncusVMConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, err := m.db.GetIncusConfig(name)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	var idx int
	if existing != nil && existing.Idx >= 2 && existing.Idx <= 4094 {
		idx = existing.Idx
	} else {
		idx, err = m.db.NextIncusIdx()
		if err != nil {
			return nil, err
		}
	}
	ipv4, ipv6s := m.computeIPs(idx)
	if m.ipv6Only {
		if len(ipv6s) == 0 {
			return nil, fmt.Errorf("IPv6-only containers require an IPv6 subnet (set IPV6_MODE=subnet/snat); current ipv6_mode=%q", m.ipv6Mode)
		}
		ipv4 = ""
	}
	network := &db.IncusVMConfig{
		VMID: name, Container: name, Idx: idx, Image: image,
		IPv4: ipv4, IPv6: firstOrEmpty(ipv6s), IPv6s: strings.Join(ipv6s, ","), IPv6Only: m.ipv6Only,
	}
	if err := m.db.SaveIncusConfig(network); err != nil {
		return nil, fmt.Errorf("reserve network for %s: %w", name, err)
	}
	return network, nil
}

func (m *Manager) startVM(ctx context.Context, vmID string) error {
	return changeInstanceState(ctx, vmID, api.InstanceStatePut{Action: "start"})
}

func (m *Manager) configureRunningInstance(ctx context.Context, client incus.InstanceServer, vmID, distro, rootPassword, ipv4 string, ipv6s []string, ipv6Mask, gw6 string) error {
	if err := execInstanceForCreate(ctx, client, vmID, []string{"/bin/sh", "-c", "mkdir -p /etc/cloud /etc/network /etc/systemd/network /etc/ssh/sshd_config.d /usr/local/sbin /run/sshd"}); err != nil {
		return fmt.Errorf("prepare configuration directories: %w", err)
	}

	if err := putInstanceFile(client, vmID, "/run/runman-root-password", "root:"+rootPassword+"\n", 0o600); err != nil {
		return fmt.Errorf("stage root password: %w", err)
	}
	defer func() { _ = client.DeleteInstanceFile(vmID, "/run/runman-root-password") }()

	sshConfig := "PermitRootLogin yes\nPasswordAuthentication yes\n"
	banner := m.bannerContent()
	if banner != "" {
		sshConfig += "Banner /etc/issue.net\n"
		if err := putInstanceFile(client, vmID, "/etc/motd", banner+"\n", 0o644); err != nil {
			return fmt.Errorf("write motd: %w", err)
		}
		if err := putInstanceFile(client, vmID, "/etc/issue.net", banner+"\n", 0o644); err != nil {
			return fmt.Errorf("write SSH banner: %w", err)
		}
	}
	if err := putInstanceFile(client, vmID, "/etc/ssh/sshd_config.d/99-runman.conf", sshConfig, 0o644); err != nil {
		return fmt.Errorf("write SSH policy: %w", err)
	}

	var networkPath, networkConfig, activate string
	if distro == "alpine" {
		// Alpine's cloud-init package may probe the legacy /dev/lxd socket on
		// Incus 6 and then wait several minutes for unrelated EC2 metadata. The
		// Agent owns credentials and networking for these instances, so disable
		// cloud-init before it can race with the deterministic runtime config.
		if err := putInstanceFile(client, vmID, "/etc/cloud/cloud-init.disabled", "managed by runman-agent\n", 0o644); err != nil {
			return fmt.Errorf("disable Alpine cloud-init: %w", err)
		}
		networkPath = "/etc/network/interfaces"
		networkConfig = "auto lo\niface lo inet loopback\n\nauto eth0\n"
		if ipv4 != "" {
			networkConfig += fmt.Sprintf("iface eth0 inet static\n  address %s\n  netmask 255.255.240.0\n  gateway 10.91.0.1\n", ipv4)
		} else {
			networkConfig += "# IPv6-only container: no IPv4 configured\n"
		}
		for i, addr := range ipv6s {
			networkConfig += fmt.Sprintf("\niface eth0 inet6 static\n  address %s\n  netmask %s\n", addr, ipv6Mask)
			if i == 0 {
				networkConfig += fmt.Sprintf("  gateway %s\n  dns-nameservers 2606:4700:4700::1111\n", gw6)
			}
		}
		activate = "if command -v rc-service >/dev/null 2>&1; then " +
			"for svc in cloud-final cloud-config cloud-init cloud-init-local; do rc-service \"$svc\" stop >/dev/null 2>&1 || true; done; " +
			"rc-update del cloud-init-local boot >/dev/null 2>&1 || true; rc-update del cloud-init boot >/dev/null 2>&1 || true; " +
			"rc-update del cloud-config default >/dev/null 2>&1 || true; rc-update del cloud-final default >/dev/null 2>&1 || true; " +
			"rc-update add networking boot >/dev/null 2>&1 || true; rc-update add sshd default >/dev/null 2>&1 || true; " +
			"rc-service networking restart; ssh-keygen -A; rc-service sshd restart; " +
			"else /usr/local/sbin/runman-network-init; ssh-keygen -A; " +
			"grep -qF '::wait:/usr/local/sbin/runman-network-init' /etc/inittab || echo '::wait:/usr/local/sbin/runman-network-init' >> /etc/inittab; " +
			"grep -qF '::respawn:/usr/sbin/sshd -D -e' /etc/inittab || echo '::respawn:/usr/sbin/sshd -D -e' >> /etc/inittab; " +
			"pkill sshd >/dev/null 2>&1 || true; /usr/sbin/sshd; fi"
	} else {
		networkPath = "/etc/systemd/network/10-eth0.network"
		networkConfig = "[Match]\nName=eth0\n\n[Network]\nDNS=2606:4700:4700::1111\n"
		if ipv4 != "" {
			networkConfig += fmt.Sprintf("\n[Address]\nAddress=%s/20\n\n[Route]\nGateway=10.91.0.1\n", ipv4)
		}
		for i, addr := range ipv6s {
			networkConfig += fmt.Sprintf("\n[Address]\nAddress=%s/%s\n", addr, ipv6Mask)
			if i == 0 {
				networkConfig += fmt.Sprintf("\n[Route]\nGateway=%s\n", gw6)
			}
		}
		activate = "rm -f /etc/systemd/network/10-cloud-init-*.network /run/systemd/network/10-cloud-init-*.network; systemctl restart systemd-networkd; ssh-keygen -A; systemctl enable --now ssh"
	}
	if err := putInstanceFile(client, vmID, networkPath, networkConfig, 0o644); err != nil {
		return fmt.Errorf("write network configuration: %w", err)
	}
	if distro == "alpine" {
		fallbackNetworkInit := "#!/bin/sh\n" +
			"attempt=0\n" +
			"while [ \"$attempt\" -lt 30 ]; do\n" +
			"  if ip link show eth0 >/dev/null 2>&1 && ifup -f eth0; then exit 0; fi\n" +
			"  attempt=$((attempt + 1))\n" +
			"  sleep 1\n" +
			"done\n" +
			"exit 1\n"
		if err := putInstanceFile(client, vmID, "/usr/local/sbin/runman-network-init", fallbackNetworkInit, 0o755); err != nil {
			return fmt.Errorf("write Alpine network init fallback: %w", err)
		}
	}

	command := "chpasswd < /run/runman-root-password; rm -f /run/runman-root-password; " +
		"grep -q '^Include /etc/ssh/sshd_config.d/\\*.conf' /etc/ssh/sshd_config 2>/dev/null || echo 'Include /etc/ssh/sshd_config.d/*.conf' >> /etc/ssh/sshd_config; " + activate
	if err := execInstanceForCreate(ctx, client, vmID, []string{"/bin/sh", "-c", command}); err != nil {
		return fmt.Errorf("activate instance configuration: %w", err)
	}

	// ifupdown-ng does not install a resolv.conf manager by default. In that
	// case dns-nameservers in /etc/network/interfaces is silently ignored and
	// lightweight Alpine images are left with an empty /etc/resolv.conf. Write
	// an explicit resolver file after the network restart so IPv6-only guests
	// can resolve names without depending on image-specific cloud-init hooks.
	if err := execInstanceForCreate(ctx, client, vmID, []string{"/bin/sh", "-c", "rm -f /etc/resolv.conf"}); err != nil {
		return fmt.Errorf("prepare resolver configuration: %w", err)
	}
	if err := putInstanceFile(client, vmID, "/etc/resolv.conf", instanceResolvConf(ipv4, len(ipv6s) > 0), 0o644); err != nil {
		return fmt.Errorf("write resolver configuration: %w", err)
	}
	return nil
}

func instanceResolvConf(ipv4 string, hasIPv6 bool) string {
	var b strings.Builder
	b.WriteString("# Managed by runman-agent\n")
	if ipv4 != "" {
		fmt.Fprintf(&b, "nameserver %s\n", IPv4Resolver)
	}
	if hasIPv6 {
		fmt.Fprintf(&b, "nameserver %s\n", IPv6Resolver)
		fmt.Fprintf(&b, "nameserver %s\n", IPv6ResolverBackup)
	}
	if ipv4 == "" && !hasIPv6 {
		fmt.Fprintf(&b, "nameserver %s\n", IPv4Resolver)
	}
	b.WriteString("options timeout:2 attempts:3\n")
	return b.String()
}

func putInstanceFile(client incus.InstanceServer, vmID, path, content string, mode int) error {
	return client.CreateInstanceFile(vmID, path, incus.InstanceFileArgs{
		Content:   strings.NewReader(content),
		UID:       0,
		GID:       0,
		Mode:      mode,
		Type:      "file",
		WriteMode: "overwrite",
	})
}

func execInstanceForCreate(ctx context.Context, client incus.InstanceServer, vmID string, command []string) error {
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		op, err := client.ExecInstance(vmID, api.InstanceExecPost{Command: command}, nil)
		if err == nil {
			id := op.Get().ID
			result, _, err := client.GetOperationWait(id, -1)
			if err != nil {
				return fmt.Errorf("wait for guest setup on %s (operation %s): %w", vmID, id, err)
			}
			if result.StatusCode != api.Success {
				return fmt.Errorf("guest setup on %s (operation %s) returned %s: %s", vmID, id, result.Status, result.Err)
			}
			if exitCode, ok := result.Metadata["return"].(float64); ok && exitCode != 0 {
				return fmt.Errorf("guest setup on %s (operation %s) exited with status %g", vmID, id, exitCode)
			}
			return nil
		}
		// A transport failure or deadline can leave an accepted exec in
		// flight. Retry only a response that clearly rejected the request.
		if !api.StatusErrorCheck(err, http.StatusNotFound, http.StatusConflict) {
			return err
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return lastErr
}

func (m *Manager) stopVM(ctx context.Context, vmID string, force bool) error {
	return changeInstanceState(ctx, vmID, stopRequest(force))
}

func (m *Manager) restartVM(ctx context.Context, vmID string) error {
	return changeInstanceState(ctx, vmID, api.InstanceStatePut{Action: "restart", Force: true})
}

func (m *Manager) ensureReadyImage(ctx context.Context, baseAlias, readyAlias, distro string, baseIsLocal bool) error {
	ctx, cancel := context.WithTimeout(ctx, imageBuildTimeout)
	defer cancel()
	client, err := m.connectProvisioning(ctx)
	if err != nil {
		return err
	}
	defer client.Disconnect()
	builderName := imageBuilderName(readyAlias)
	if err := checkLifecycleOperations(client, builderName); err != nil {
		return err
	}
	if err := reclaimStoppedImageBuilder(client, builderName, readyAlias); err != nil {
		return fmt.Errorf("check previous image builder before retrying: %w", err)
	}
	if _, _, err := client.GetImageAlias(readyAlias); err == nil {
		return nil
	} else if !api.StatusErrorCheck(err, http.StatusNotFound) {
		return fmt.Errorf("recheck ready image %s after builder recovery: %w", readyAlias, err)
	}

	pkgSSH := "openssh-server"
	pkgCron := "cron"
	if distro == "alpine" {
		pkgSSH = "openssh"
		pkgCron = "cronie"
	}

	packageConfig := fmt.Sprintf(`packages:
  - bash
  - wget
  - curl
  - %s
  - sshpass
  - sudo
  - %s
  - lsof
  - iptables
  - dos2unix
`, pkgSSH, pkgCron)
	packageSetup := "- [ sh, -c, \"echo 'Acquire::ForceIPv4 \\\"true\\\";' > /etc/apt/apt.conf.d/99force-ipv4\" ]\n  - apt-get update"

	// packages 模块失败（网络未就绪/源故障）不会阻止 runcmd，因此 runcmd 里
	// 带重试兜底安装，且 build_done 必须在确认 sshd 和包更新成功后才落盘，
	// 避免把缺少 sshd 或仍有旧版 OpenSSH 的镜像发布成 ready 别名。
	installCmd := fmt.Sprintf("apt-get update && apt-get install -y bash wget curl %s sshpass sudo %s lsof iptables dos2unix", pkgSSH, pkgCron)
	retryCmd := fmt.Sprintf("for i in $(seq 1 30); do command -v sshd >/dev/null 2>&1 && break; %s; sleep 5; done", installCmd)
	buildDoneCmd := "if command -v sshd >/dev/null 2>&1; then touch /root/build_done; else touch /root/build_failed; fi"
	if distro == "alpine" {
		// OpenRC may leave networking stopped even when cloud-init writes a
		// DHCP configuration. Start it after that configuration is in place,
		// before doing any package operations in this builder.
		packageConfig = ""
		packageSetup = `- |
    if ! timeout -k 5 30 rc-service networking start; then
      echo network > /root/build_failed
      exit 1
    fi`
		const packageUpdateMarker = "/root/.runman-apk-upgrade-ok"
		versionCheckCmd := fmt.Sprintf("test $(awk '/^P:openssh-server$/ { wanted=1; next } wanted && /^V:/ { print substr($0,3); exit } wanted && /^[A-Z]:/ { wanted=0 }' /lib/apk/db/installed) = %s", alpineOpenSSHFixedVersion)
		installCmd = fmt.Sprintf("rm -f %s && apk upgrade -U -a && apk add --no-cache bash wget curl %s sshpass sudo %s lsof iptables dos2unix && touch %s", packageUpdateMarker, pkgSSH, pkgCron, packageUpdateMarker)
		retryCmd = fmt.Sprintf("for i in $(seq 1 30); do %s && test -f %s && command -v sshd >/dev/null 2>&1 && break; sleep 5; done", installCmd, packageUpdateMarker)
		buildDoneCmd = fmt.Sprintf("if test -f %s && command -v sshd >/dev/null 2>&1 && %s; then rm -f %s && touch /root/build_done; else touch /root/build_failed; fi", packageUpdateMarker, versionCheckCmd, packageUpdateMarker)
	}

	builderUserData := fmt.Sprintf(`#cloud-config
ssh_pwauth: true
manage_resolv_conf: true
resolv_conf:
  nameservers: ['1.1.1.1', '8.8.8.8']
%sruncmd:
  %s
  - [ sh, -c, %s ]
  - mkdir -p /etc/ssh/sshd_config.d
  - [ sh, -c, "printf 'PermitRootLogin yes\\nPasswordAuthentication yes\\nListenAddress 0.0.0.0\\nListenAddress ::\\n' > /etc/ssh/sshd_config.d/99-runman.conf" ]
  - sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
  - sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
  - [ sh, -c, "systemctl enable ssh 2>/dev/null || rc-update add sshd default 2>/dev/null || true" ]
  - [ sh, -c, "systemctl enable %s 2>/dev/null || rc-update add %s default 2>/dev/null || true" ]
  - [ sh, -c, %s ]
`, packageConfig, packageSetup, strconv.Quote(retryCmd), pkgCron, pkgCron, strconv.Quote(buildDoneCmd))

	var builderSource api.InstanceSource
	if baseIsLocal {
		// 本地已导入的定制基础镜像（如 podcctv/alpine-base），不使用 simplestreams 远端
		builderSource = api.InstanceSource{
			Type:  "image",
			Alias: baseAlias,
		}
	} else if m.imageMirror != "" && distro == "alpine" {
		// 优先从私有 simplestreams 镜像服务器拉取 alpine 基础镜像
		builderSource = api.InstanceSource{
			Type:     "image",
			Server:   m.imageMirror,
			Protocol: "simplestreams",
			Alias:    MirrorAlpineImage,
		}
	} else {
		builderSource = api.InstanceSource{
			Type:     "image",
			Server:   "https://images.linuxcontainers.org",
			Protocol: "simplestreams",
			Alias:    baseAlias,
		}
	}

	// Cloud-init installs packages while preparing this image. Attach the NIC
	// explicitly because some Incus hosts keep their default profile disk-only.
	builderDevices := map[string]map[string]string{
		"eth0": {
			"type":    "nic",
			"network": IncusBridge,
		},
	}

	request := api.InstancesPost{
		Name:   builderName,
		Type:   api.InstanceTypeContainer,
		Source: builderSource,
		InstancePut: api.InstancePut{
			Config: map[string]string{
				"cloud-init.user-data": builderUserData,
				imageBuilderAliasKey:   readyAlias,
			},
			Devices: builderDevices,
		},
	}
	op, err := client.CreateInstance(request)
	if m.imageMirror != "" && builderSource.Server == m.imageMirror &&
		api.StatusErrorCheck(err, http.StatusBadRequest, http.StatusNotFound) {
		log.Printf("[Incus] mirror rejected create for %s, falling back to images.linuxcontainers.org", builderName)
		request.Source.Server = "https://images.linuxcontainers.org"
		request.Source.Alias = baseAlias
		op, err = client.CreateInstance(request)
	}
	if err != nil {
		return fmt.Errorf("submit creation of builder %s: %w", builderName, err)
	}
	if err := waitLifecycleOperation(client, op.Get().ID, builderName, "create builder"); err != nil {
		return err
	}
	created, _, err := client.GetInstance(builderName)
	if err != nil {
		return fmt.Errorf("read newly created builder %s: %w", builderName, err)
	}
	if created.Config[imageBuilderAliasKey] != readyAlias {
		return fmt.Errorf("ownership of newly created builder %s could not be verified", builderName)
	}
	generation, err := removalGeneration(created)
	if err != nil {
		return err
	}

	cleanupBuilder := false
	defer func() {
		if cleanupBuilder {
			if err := removeInstance(context.WithoutCancel(ctx), builderName, generation); err != nil {
				log.Printf("[Incus] Cleanup image builder %s: %v", builderName, err)
			}
		}
	}()

	if err := m.startVM(ctx, builderName); err != nil {
		return err
	}
	cleanupBuilder = true

	log.Printf("[Incus] Waiting for builder %s to complete installation...", builderName)
	if err := waitForBuilderPackages(ctx, client, builderName); err != nil {
		return err
	}

	// 清理构建标记，避免其残留在发布的镜像里
	if err := client.DeleteInstanceFile(builderName, "/root/build_done"); err != nil {
		return fmt.Errorf("remove readiness marker from %s: %w", builderName, err)
	}

	cleanupBuilder = false
	stopCtx, cancelStop := context.WithTimeout(ctx, lifecycleTimeout)
	stopClient, err := m.connectProvisioning(stopCtx)
	if err != nil {
		cancelStop()
		return fmt.Errorf("connect to stop image builder %s: %w", builderName, err)
	}
	err = stopPreparedImageBuilder(stopCtx, stopClient, builderName, readyAlias, generation)
	stopClient.Disconnect()
	cancelStop()
	if err != nil {
		return err
	}
	log.Printf("[Incus] Publishing image %s from builder %s", readyAlias, builderName)

	op, err = client.CreateImage(api.ImagesPost{
		Source: &api.ImagesPostSource{
			Type: "instance",
			Name: builderName,
		},
		Aliases: []api.ImageAlias{{Name: readyAlias}},
	}, nil)
	if err != nil {
		return fmt.Errorf("submit image publication from %s: %w", builderName, err)
	}
	if err := waitLifecycleOperation(client, op.Get().ID, builderName, "publish image"); err != nil {
		return err
	}
	cleanupBuilder = true
	return nil
}

// computeIPs 根据索引计算静态 IPv4 以及（IPv6 模式下）一组静态 IPv6 地址。
// 每个容器分配 m.ipv6Alloc 个 IPv6 地址，支持非 /64 网段的精细化分配
// （例如在一个 /64 内给某容器连续分配 10 个可用地址）。
func (m *Manager) computeIPs(idx int) (ipv4 string, ipv6s []string) {
	host := idx & 0xff
	subnet := (idx >> 8) & 0xf
	ipv4 = fmt.Sprintf("10.91.%d.%d", subnet, host)

	n := m.ipv6Alloc
	if n < 1 {
		n = 1
	}

	switch m.ipv6Mode {
	case "subnet":
		prefix, err := netip.ParsePrefix(m.ipv6Subnet)
		if err == nil && prefix.Addr().Is6() {
			prefix = prefix.Masked()
			// idx starts at 2. Reserve offset 0 and 1, then pack each VM's
			// allocation contiguously within the first /112.
			base := uint64(2 + (idx-2)*n)
			for k := 0; k < n; k++ {
				addr, ok := addIPv6Offset(prefix.Addr(), base+uint64(k))
				if !ok || !prefix.Contains(addr) {
					return ipv4, nil
				}
				ipv6s = append(ipv6s, addr.String())
			}
		}
	case "snat":
		base := idx * n
		for k := 0; k < n; k++ {
			ipv6s = append(ipv6s, fmt.Sprintf("fd91:cafe:cafe:10::%x", base+k))
		}
	}
	return
}

// ipv6Gateway 返回容器 IPv6 静态地址应使用的网关。
// subnet 模式下网关必须是 incusbr0 的桥地址（<前缀>::1），而非宿主机公网地址；
// snat 模式使用 ULA 网关；其余回退到宿主机地址。
func (m *Manager) ipv6Gateway() string {
	if m.ipv6Mode == "subnet" && m.ipv6Subnet != "" {
		if prefix, err := netip.ParsePrefix(m.ipv6Subnet); err == nil && prefix.Addr().Is6() {
			// The installer assigns the last address of the first /112 to
			// incusbr0. This avoids colliding with routed-prefix host ::1/128.
			if addr, ok := addIPv6Offset(prefix.Masked().Addr(), 0xffff); ok && prefix.Contains(addr) {
				return addr.String()
			}
		}
	}
	if m.ipv6Mode == "snat" {
		return "fd91:cafe:cafe:10::1"
	}
	if m.ipv6Addr != "" {
		return m.ipv6Addr
	}
	return "fd91:cafe:cafe:10::1"
}

// addIPv6Offset adds a small allocation offset to an IPv6 address without
// relying on textual `::` placement. It therefore works for every valid CIDR
// spelling, including fully expanded and non-/64 prefixes.
func addIPv6Offset(addr netip.Addr, offset uint64) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	carry := offset
	for i := len(b) - 1; i >= 0 && carry > 0; i-- {
		sum := uint64(b[i]) + (carry & 0xff)
		b[i] = byte(sum)
		carry = (carry >> 8) + (sum >> 8)
	}
	if carry != 0 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16(b), true
}

// ── 自定义欢迎页 / SSH 登录横幅 ─────────────────────────────────────────────────

const (
	bannerDefault = `========================================
 NarwhalCloud NAT VPS — 欢迎使用
 本实例由 NarwhalCloud Agent 管理
 请勿进行未授权操作，所有行为均被记录
========================================`

	bannerMinimal = `NarwhalCloud NAT VPS — Authorized access only`

	// bannerProject 是面向客户的"预设项目"模板，部署方可按需替换文本。
	bannerProject = `========================================
  欢迎使用我们的 NAT VPS 服务
  - 控制面板：https://host.example.com
  - 文档中心：https://docs.example.com
  - 技术支持：support@example.com
  祝您使用愉快！
========================================`
)

// bannerContent 根据预设类型返回横幅文本。
// preset 取值：none / default / minimal / project / custom（custom 时使用 bannerText）。
func (m *Manager) bannerContent() string {
	switch m.bannerPreset {
	case "none", "":
		return ""
	case "custom":
		if strings.TrimSpace(m.bannerText) != "" {
			return m.bannerText
		}
		return bannerDefault
	case "minimal":
		return bannerMinimal
	case "project":
		return bannerProject
	default:
		return bannerDefault
	}
}

// indentLines 给文本的每一行加上统一前缀（用于嵌进 cloud-init write_files 的内容块）。
func indentLines(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}

// firstOrEmpty 返回切片首个元素，空切片返回空串。
func firstOrEmpty(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func (m *Manager) ResetPassword(_ context.Context, vmID, password string) error {
	_, err := m.client.ExecInstance(vmID, api.InstanceExecPost{
		Command: []string{"bash", "-c", fmt.Sprintf("echo 'root:%s' | chpasswd", password)},
	}, nil)
	return err
}

func (m *Manager) GetVMInfo(_ context.Context, vmID string) (*agent.VMSummary, error) {
	state, _, err := m.client.GetInstanceState(vmID)
	if err != nil {
		return nil, err
	}

	var ips []string
	for _, iface := range state.Network {
		for _, addr := range iface.Addresses {
			if addr.Scope == "global" {
				ips = append(ips, addr.Address)
			}
		}
	}

	return &agent.VMSummary{
		VmId:      vmID,
		Status:    mapStatus(state.Status),
		Ips:       ips,
		RamUsedMb: state.Memory.Usage / 1024 / 1024,
	}, nil
}

// GetInstanceIdentity returns the Incus volatile UUID used to distinguish a
// managed instance from a same-name replacement before host firewall changes.
func (m *Manager) GetInstanceIdentity(_ context.Context, vmID string) (string, error) {
	instances, err := m.client.GetInstances(api.InstanceTypeAny)
	if err != nil {
		return "", err
	}
	for _, instance := range instances {
		if instance.Name != vmID {
			continue
		}
		identity := strings.TrimSpace(instance.Config["volatile.uuid"])
		if _, err := uuid.Parse(identity); err != nil {
			return "", fmt.Errorf("Incus instance %q has no valid volatile.uuid", vmID)
		}
		return identity, nil
	}
	return "", fmt.Errorf("Incus instance %q not found in the default project", vmID)
}

func (m *Manager) ListVMs(_ context.Context) ([]*agent.VMSummary, error) {
	instances, err := m.client.GetInstances(api.InstanceTypeAny)
	if err != nil {
		return nil, err
	}

	var result []*agent.VMSummary
	for _, inst := range instances {
		summary, _ := m.GetVMInfo(nil, inst.Name)
		if summary != nil {
			result = append(result, summary)
		}
	}
	return result, nil
}

func (m *Manager) GetVMLocalIP(_ context.Context, vmID string) (string, error) {
	conf, err := m.db.GetIncusConfig(vmID)
	if err != nil {
		return "", err
	}
	return incusForwardIP(conf.IPv4, conf.IPv6), nil
}

func (m *Manager) GetVMLocalIPv6(_ context.Context, vmID string) (string, error) {
	conf, err := m.db.GetIncusConfig(vmID)
	if err != nil {
		return "", err
	}
	return addressWithoutCIDR(conf.IPv6), nil
}

func incusForwardIP(ipv4, ipv6 string) string {
	if ip := addressWithoutCIDR(ipv4); ip != "" {
		return ip
	}
	return addressWithoutCIDR(ipv6)
}

func addressWithoutCIDR(value string) string {
	parts := strings.SplitN(strings.TrimSpace(value), "/", 2)
	return parts[0]
}

func (m *Manager) GetSupportedImages(_ context.Context) ([]*agent.OSImageInfo, error) {
	return []*agent.OSImageInfo{
		// Keep the fork's custom Alpine image first so the web panel selects it
		// by default. Debian remains available as an explicit alternative.
		{Id: "alpine", Name: "Alpine (podcctv custom Incus image)"},
		{Id: "debian", Name: "Debian (Incus)"},
	}, nil
}

func (m *Manager) AttachTTY(ctx context.Context, vmID string, stdin io.Reader, stdout io.Writer, resize <-chan manager.ResizeEvent) error {
	post := api.InstanceExecPost{
		Command:     []string{"bash"},
		WaitForWS:   true,
		Interactive: true,
	}

	go func() {
		for rs := range resize {
			_ = rs
		}
	}()

	args := &incus.InstanceExecArgs{
		Stdin:    stdin,
		Stdout:   stdout,
		Stderr:   stdout,
		Control:  nil,
		DataDone: make(chan bool),
	}

	op, err := m.client.ExecInstance(vmID, post, args)
	if err != nil {
		return err
	}

	go func() {
		<-ctx.Done()
	}()

	err = op.Wait()
	<-args.DataDone
	return err
}

func (m *Manager) Cleanup(ctx context.Context) error {
	if !m.mu.TryLock() {
		return nil
	}
	defer m.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	client, err := connectLifecycle(ctx)
	if err != nil {
		return err
	}
	defer client.Disconnect()
	instances, err := client.GetInstances(api.InstanceTypeAny)
	if err != nil {
		return err
	}

	// 获取数据库中登记的所有虚拟机，DB 出错时必须中止：
	// 空列表会把所有实例误判为幽灵实例并删除。
	configs, err := m.db.ListVMConfigs()
	if err != nil {
		log.Printf("[Incus] Cleanup: failed to list VM configs, skipping to avoid false deletions: %v", err)
		return err
	}
	registered := make(map[string]bool, len(configs))
	for _, c := range configs {
		registered[c.VMID] = true
	}
	live := make(map[string]bool, len(instances))
	for _, inst := range instances {
		live[inst.Name] = true
	}

	for _, inst := range instances {
		if !registered[inst.Name] && !strings.HasPrefix(inst.Name, "builder-") {
			log.Printf("[Incus] Unregistered instance %s (%s); existing instance retained", inst.Name, inst.Status)
		}
	}

	return m.cleanupOrphanPortForwards(registered, live)
}

func (m *Manager) checkInstanceNameAvailable(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	client, err := m.connectProvisioning(ctx)
	if err != nil {
		return err
	}
	defer client.Disconnect()
	if err := checkLifecycleOperations(client, name); err != nil {
		return err
	}
	return requireAbsentInstance(client, name)
}

func requireAbsentInstance(client incus.InstanceServer, name string) error {
	_, _, err := client.GetInstance(name)
	if api.StatusErrorCheck(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check Incus instance name %s: %w", name, err)
	}
	return fmt.Errorf("Incus instance %s already exists; explicit reinstall is required to replace it", name)
}

func (m *Manager) cleanupOrphanPortForwards(registered, live map[string]bool) error {
	forwards, err := m.db.ListAllPortForwards()
	if err != nil {
		log.Printf("[Incus] Cleanup: failed to list port forwards; keeping existing rows: %v", err)
		return err
	}
	orphanCounts := make(map[string]int)
	for _, forward := range forwards {
		if forward == nil || registered[forward.VMID] || live[forward.VMID] {
			continue
		}
		orphanCounts[forward.VMID]++
	}
	for vmID, count := range orphanCounts {
		log.Printf(
			"[Incus] Cleanup: removing %d port-forward rule(s) for %s; no Go VM record or Incus instance exists",
			count, vmID,
		)
		if err := m.db.DeletePortForwardsForVM(vmID); err != nil {
			return fmt.Errorf("delete orphan port forwards for %s: %w", vmID, err)
		}
	}
	return nil
}

func (m *Manager) GetVMNetStats(_ context.Context, vmID string) (*manager.VMNetStats, error) {
	state, _, err := m.client.GetInstanceState(vmID)
	if err != nil {
		return nil, err
	}
	var in, out int64
	for name, iface := range state.Network {
		if name == "lo" {
			continue
		}
		in += iface.Counters.BytesReceived
		out += iface.Counters.BytesSent
	}
	return &manager.VMNetStats{
		VMID:     vmID,
		InBytes:  in,
		OutBytes: out,
	}, nil
}

func mapStatus(s string) agent.VMStatus {
	switch strings.ToLower(s) {
	case "running":
		return agent.VMStatus_VM_STATUS_RUNNING
	case "stopped":
		return agent.VMStatus_VM_STATUS_STOPPED
	case "starting", "stopping":
		return agent.VMStatus_VM_STATUS_CREATING
	default:
		return agent.VMStatus_VM_STATUS_ERROR
	}
}
