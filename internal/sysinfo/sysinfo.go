// Package sysinfo reads the server's CPU, memory, disk, load, uptime and
// network counters from /proc, for the dashboard and the node cards.
package sysinfo

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Info is a snapshot of the server.
type Info struct {
	Hostname   string  `json:"hostname"`
	OS         string  `json:"os,omitempty"`
	Kernel     string  `json:"kernel,omitempty"`
	Arch       string  `json:"arch"`
	Cores      int     `json:"cores"`
	CPUPercent float64 `json:"cpuPercent"`
	MemTotal   uint64  `json:"memTotalBytes"`
	MemUsed    uint64  `json:"memUsedBytes"`
	SwapTotal  uint64  `json:"swapTotalBytes"`
	SwapUsed   uint64  `json:"swapUsedBytes"`
	DiskTotal  uint64  `json:"diskTotalBytes"`
	DiskUsed   uint64  `json:"diskUsedBytes"`
	Load1      float64 `json:"load1"`
	Load5      float64 `json:"load5"`
	Load15     float64 `json:"load15"`
	Uptime     int64   `json:"uptimeSeconds"`
	NetRx      uint64  `json:"netRxBytes"`
	NetTx      uint64  `json:"netTxBytes"`
	// NetRxRate and NetTxRate are bytes per second since the last reading.
	NetRxRate float64 `json:"netRxRate"`
	NetTxRate float64 `json:"netTxRate"`
}

// Sampler keeps the previous CPU and network readings, so each Read reports
// usage since the last one.
type Sampler struct {
	mu       sync.Mutex
	at       time.Time
	cpuIdle  uint64
	cpuTotal uint64
	rx, tx   uint64
}

// Default is shared by the panel and the node.
var Default = &Sampler{}

// Read returns a snapshot. The first call measures the CPU over a short pause.
func (s *Sampler) Read() Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	info := Info{Arch: runtime.GOARCH, Cores: runtime.NumCPU()}
	info.Hostname, _ = os.Hostname()
	info.OS = osName()
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(string(b))
	}

	idle, total, ok := cpuTimes()
	if ok && s.at.IsZero() {
		time.Sleep(200 * time.Millisecond)
		s.cpuIdle, s.cpuTotal = idle, total
		idle, total, _ = cpuTimes()
	}
	if ok && total > s.cpuTotal {
		dt, di := float64(total-s.cpuTotal), float64(idle-s.cpuIdle)
		info.CPUPercent = round1(100 * (dt - di) / dt)
	}
	s.cpuIdle, s.cpuTotal = idle, total

	mem := meminfo()
	info.MemTotal = mem["MemTotal"]
	if avail, ok := mem["MemAvailable"]; ok && avail <= info.MemTotal {
		info.MemUsed = info.MemTotal - avail
	}
	info.SwapTotal = mem["SwapTotal"]
	if free := mem["SwapFree"]; free <= info.SwapTotal {
		info.SwapUsed = info.SwapTotal - free
	}

	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		info.DiskTotal = st.Blocks * uint64(st.Bsize)
		info.DiskUsed = (st.Blocks - st.Bfree) * uint64(st.Bsize)
	}

	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			info.Load1, _ = strconv.ParseFloat(f[0], 64)
			info.Load5, _ = strconv.ParseFloat(f[1], 64)
			info.Load15, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			v, _ := strconv.ParseFloat(f[0], 64)
			info.Uptime = int64(v)
		}
	}

	now := time.Now()
	info.NetRx, info.NetTx = netCounters()
	if !s.at.IsZero() && info.NetRx >= s.rx && info.NetTx >= s.tx {
		if secs := now.Sub(s.at).Seconds(); secs > 0 {
			info.NetRxRate = float64(info.NetRx-s.rx) / secs
			info.NetTxRate = float64(info.NetTx-s.tx) / secs
		}
	}
	s.rx, s.tx, s.at = info.NetRx, info.NetTx, now
	return info
}

func round1(v float64) float64 {
	if v < 0 {
		return 0
	}
	return float64(int64(v*10+0.5)) / 10
}

// cpuTimes returns the idle and total jiffies from the first line of /proc/stat.
func cpuTimes() (idle, total uint64, ok bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, 0, false
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	for i, v := range fields[1:] {
		n, _ := strconv.ParseUint(v, 10, 64)
		total += n
		if i == 3 || i == 4 { // idle and iowait
			idle += n
		}
	}
	return idle, total, true
}

func meminfo() map[string]uint64 {
	out := map[string]uint64{}
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		n, _ := strconv.ParseUint(f[0], 10, 64)
		if len(f) > 1 && f[1] == "kB" {
			n *= 1024
		}
		out[name] = n
	}
	return out
}

// netCounters sums received and sent bytes of every interface but loopback.
func netCounters() (rx, tx uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(name) == "lo" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		r, _ := strconv.ParseUint(fields[0], 10, 64)
		t, _ := strconv.ParseUint(fields[8], 10, 64)
		rx += r
		tx += t
	}
	return rx, tx
}

func osName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}
