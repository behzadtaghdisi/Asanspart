// Package sysinfo reads the server's CPU, memory, disk, load, uptime and
// network counters from /proc, for the dashboard and the node cards.
package sysinfo

import (
	"bufio"
	"cmp"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Info is a snapshot of the server.
type Info struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os,omitempty"`
	Kernel   string `json:"kernel,omitempty"`
	Arch     string `json:"arch"`
	Cores    int    `json:"cores"`
	// CPUPercent is what programs on this server use. CPUSteal is the time
	// the host gave to other virtual servers instead of this one: the
	// server is slow then, but nothing on it is to blame.
	CPUPercent float64 `json:"cpuPercent"`
	CPUSteal   float64 `json:"cpuStealPercent,omitempty"`
	// Top are the programs that use the CPU most, in percent of all cores.
	Top       []Process `json:"topProcesses,omitempty"`
	MemTotal  uint64    `json:"memTotalBytes"`
	MemUsed   uint64    `json:"memUsedBytes"`
	SwapTotal uint64    `json:"swapTotalBytes"`
	SwapUsed  uint64    `json:"swapUsedBytes"`
	DiskTotal uint64    `json:"diskTotalBytes"`
	DiskUsed  uint64    `json:"diskUsedBytes"`
	Load1     float64   `json:"load1"`
	Load5     float64   `json:"load5"`
	Load15    float64   `json:"load15"`
	Uptime    int64     `json:"uptimeSeconds"`
	NetRx     uint64    `json:"netRxBytes"`
	NetTx     uint64    `json:"netTxBytes"`
	// NetRxRate and NetTxRate are bytes per second since the last reading.
	NetRxRate float64 `json:"netRxRate"`
	NetTxRate float64 `json:"netTxRate"`
}

// Process is the CPU use of all processes of one name.
type Process struct {
	Name       string  `json:"name"`
	CPUPercent float64 `json:"cpuPercent"`
}

const (
	// minWindow is the shortest time CPU use is measured over. Several pages
	// and the panel ask at the same moment; over a few milliseconds the
	// answer would be 0 or 100 %. Within it they get the last reading.
	minWindow = 2 * time.Second
	// maxWindow is the longest: after a pause the average since the last
	// reading says nothing about now, so a new measurement starts.
	maxWindow = time.Minute
	// firstWindow is how long a new measurement takes.
	firstWindow = 500 * time.Millisecond
	topCount    = 3
)

// Sampler keeps the previous CPU and network readings, so each Read reports
// usage since the last one.
type Sampler struct {
	mu     sync.Mutex
	at     time.Time
	cpu    cpuTime
	procs  map[int]procTime
	rx, tx uint64
	last   Info
}

type cpuTime struct{ idle, steal, total uint64 }

type procTime struct {
	name  string
	ticks uint64
}

// Default is shared by the panel and the node.
var Default = &Sampler{}

// Read returns a snapshot. The first call measures the CPU over a short
// pause; calls close together get the same snapshot.
func (s *Sampler) Read() Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	age := time.Since(s.at)
	if !s.at.IsZero() && age >= 0 && age < minWindow {
		return s.last
	}
	if s.at.IsZero() || age < 0 || age > maxWindow {
		s.cpu, _ = readCPU()
		s.procs = readProcs()
		s.rx, s.tx = netCounters()
		s.at = time.Now()
		time.Sleep(firstWindow)
	}
	info := Info{Arch: runtime.GOARCH, Cores: runtime.NumCPU()}
	info.Hostname, _ = os.Hostname()
	info.OS = osName()
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(string(b))
	}

	cpu, ok := readCPU()
	procs := readProcs()
	if ok && cpu.total > s.cpu.total {
		info.CPUPercent, info.CPUSteal = usage(s.cpu, cpu)
		info.Top = top(s.procs, procs, cpu.total-s.cpu.total)
	}
	s.cpu, s.procs = cpu, procs

	mem := meminfo()
	info.MemTotal = mem["MemTotal"]
	if avail, ok := mem["MemAvailable"]; ok && avail <= info.MemTotal {
		info.MemUsed = info.MemTotal - avail
	}
	info.SwapTotal = mem["SwapTotal"]
	if free := mem["SwapFree"]; free <= info.SwapTotal {
		info.SwapUsed = info.SwapTotal - free
	}

	info.DiskTotal, info.DiskUsed = diskUsage("/")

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
	s.rx, s.tx, s.at, s.last = info.NetRx, info.NetTx, now, info
	return info
}

func round1(v float64) float64 {
	if v < 0 {
		return 0
	}
	return float64(int64(v*10+0.5)) / 10
}

func readCPU() (cpuTime, bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTime{}, false
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return parseCPU(line)
}

// parseCPU reads the first line of /proc/stat: user nice system idle iowait
// irq softirq steal guest guest_nice. The guest times are part of user and
// nice already.
func parseCPU(line string) (c cpuTime, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return c, false
	}
	for i, v := range fields[1:min(len(fields), 9)] {
		n, _ := strconv.ParseUint(v, 10, 64)
		c.total += n
		switch i {
		case 3, 4:
			c.idle += n
		case 7:
			c.steal += n
		}
	}
	return c, true
}

// usage returns the busy and the stolen share between two readings. The
// kernel's idle and iowait counters may step back a little.
func usage(a, b cpuTime) (busy, steal float64) {
	dt := float64(b.total) - float64(a.total)
	if dt <= 0 {
		return 0, 0
	}
	di, ds := max(float64(b.idle)-float64(a.idle), 0), max(float64(b.steal)-float64(a.steal), 0)
	return min(round1(100*(dt-di-ds)/dt), 100), min(round1(100*ds/dt), 100)
}

// readProcs returns the CPU time of every process.
func readProcs() map[int]procTime {
	dir, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	defer dir.Close()
	names, _ := dir.Readdirnames(-1)
	out := make(map[int]procTime, len(names))
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + n + "/stat")
		if err != nil {
			continue
		}
		if p, ok := parseProc(string(b)); ok {
			out[pid] = p
		}
	}
	return out
}

// parseProc reads /proc/<pid>/stat. The name is in brackets and may contain
// spaces and brackets itself.
func parseProc(line string) (procTime, bool) {
	from, to := strings.IndexByte(line, '('), strings.LastIndexByte(line, ')')
	if from < 0 || to < from {
		return procTime{}, false
	}
	f := strings.Fields(line[to+1:]) // from field 3 (state) on
	if len(f) < 13 {
		return procTime{}, false
	}
	user, err1 := strconv.ParseUint(f[11], 10, 64)
	system, err2 := strconv.ParseUint(f[12], 10, 64)
	return procTime{line[from+1 : to], user + system}, err1 == nil && err2 == nil
}

// top returns the names that used the most of dt ticks, from 1 % on.
func top(old, now map[int]procTime, dt uint64) []Process {
	sum := map[string]uint64{}
	for pid, p := range now {
		before := old[pid]
		if before.name != p.name || before.ticks > p.ticks {
			continue // new since the last reading
		}
		sum[p.name] += p.ticks - before.ticks
	}
	var list []Process
	for name, n := range sum {
		if v := min(round1(100*float64(n)/float64(dt)), 100); v >= 1 {
			list = append(list, Process{name, v})
		}
	}
	slices.SortFunc(list, func(a, b Process) int {
		return cmp.Or(cmp.Compare(b.CPUPercent, a.CPUPercent), cmp.Compare(a.Name, b.Name))
	})
	return list[:min(len(list), topCount)]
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
