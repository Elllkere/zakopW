package dnsmanager

import (
	"encoding/binary"
	"fmt"
	"golang.org/x/sys/windows"
	"strings"
	"unsafe"
	"zakopw/internal/layout"
)

const nrpt = "PS_DnsClientNrptRule"

type provider struct{ dns, cache *object }

func (p provider) effective() ([]rule, error) {
	var rows []rule
	err := p.dns.call("PS_DnsClientNrptPolicy", "Get", map[string]any{"Effective": true}, func(obj *object) error {
		name, err := obj.field("Namespace")
		if err != nil {
			return err
		}
		server, err := obj.field("NameServers")
		if err != nil {
			return err
		}
		rows = append(rows, rule{name: name, server: server})
		return nil
	})
	return rows, err
}
func (p provider) list() ([]rule, error) {
	var rules []rule
	err := p.dns.call(nrpt, "Get", nil, func(obj *object) error {
		var row rule
		// Windows Update rules may have a NULL comment. All other fields
		// still require exactly one value.
		comment, err := obj.get("Comment")
		if err != nil {
			return err
		}
		defer comment.clear()
		switch comment.kind {
		case vtBstr:
			row.owner = comment.text()
		case 0, 1: // VT_EMPTY, VT_NULL
		default:
			row.invalid = true
		}
		for key, dst := range map[string]*string{"Name": &row.id, "Namespace": &row.name, "NameServers": &row.server} {
			val, err := obj.field(key)
			if err != nil {
				// Keep a foreign or modified rule visible without treating any of its
				// multi-value fields as an exact match for our singleton policy.
				row.invalid = true
			} else {
				*dst = val
			}
		}
		rules = append(rules, row)
		return nil
	})
	return rules, err
}
func (p provider) add(name, owner string) error {
	return p.dns.call(nrpt, "Add", map[string]any{"Namespace": stringList(name), "NameServers": stringList(local), "Comment": owner}, nil)
}
func (p provider) remove(id string) error {
	return p.dns.call(nrpt, "Remove", map[string]any{"Name": id, "Force": true}, nil)
}
func (p provider) flush() error { return p.cache.call("MSFT_DNSClientCache", "Clear", nil, nil) }

// Read IPv4 OWNER_PID rows. Port fields are network byte order in DWORDs.
func listenerPID(tcp bool) (uint32, error) {
	name, class, width, offset := "GetExtendedUdpTable", uintptr(1), 12, 0
	if tcp {
		name, class, width, offset = "GetExtendedTcpTable", 3, 24, 4
	}
	proc := windows.NewLazySystemDLL("iphlpapi.dll").NewProc(name)
	size := uint32(4096)
	for tries := 0; tries < 6 && size >= 4 && size < 1<<26; tries++ {
		b := make([]byte, size)
		code, _, _ := proc.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, class, 0)
		if code == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if code != 0 {
			return 0, windows.Errno(code)
		}
		n := int(binary.LittleEndian.Uint32(b))
		if n > (len(b)-4)/width {
			return 0, fmt.Errorf("bad %s response", name)
		}
		var pid uint32
		for i := 0; i < n; i++ {
			row := b[4+i*width : 4+(i+1)*width]
			if binary.BigEndian.Uint32(row[offset:]) != 0x7f000001 || binary.BigEndian.Uint16(row[offset+4:]) != 53 {
				continue
			}
			if pid != 0 {
				return 0, fmt.Errorf("ambiguous %s listener", name)
			}
			pid = binary.LittleEndian.Uint32(row[width-4:])
		}
		if pid == 0 {
			return 0, fmt.Errorf("no %s listener on 127.0.0.1:53", name)
		}
		return pid, nil
	}
	return 0, fmt.Errorf("unstable %s", name)
}
func coreListener() (windows.Handle, error) {
	pid, err := listenerPID(true)
	if err != nil {
		return 0, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return 0, err
	}
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	err = windows.QueryFullProcessImageName(h, 0, &buf[0], &size)
	udp, e := listenerPID(false)
	if err != nil || e != nil || udp != pid || !strings.EqualFold(windows.UTF16ToString(buf), layout.Core()) {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("unexpected DNS listener on TCP/UDP 53 (%v, %v)", err, e)
	}
	return h, nil
}
