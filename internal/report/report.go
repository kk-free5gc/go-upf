package report

import (
	"encoding/binary"
	"time"

	"github.com/pkg/errors"
	"github.com/wmnsk/go-pfcp/ie"

	"github.com/free5gc/go-upf/internal/logger"
)

/* WNC: What is the difference between USAR_TRIG_* and RPT_TRIG_*

USAR_TRIG_*: kernel/netlink trigger bits coming from gtp5g (32-bit mask).
RPT_TRIG_*: PFCP “Reporting/Usage Report Trigger” bits as defined by TS 29.244 (24 bits across 2–3 octets).

Where used:
USAR_TRIG_*: input from the kernel via netlink; never written on the PFCP wire as-is.
RPT_TRIG_*: used to build PFCP IEs:
	ReportingTriggers IE (2 octets) via MarshalReportingTriggersIE/IE().
	UsageReportTrigger IE (3 octets) via UsageReportTrigger.IE().

Conversion:
UsageReportTrigger.SetReportingTrigger maps each kernel USAR_TRIG_* bit to the correct RPT_TRIG_* bit before serialization.

Bit width and extra flags:
USAR_TRIG_* is 32-bit and includes kernel-only flags not present in PFCP: IMMER, TERMR, MONIT, TEBUR, EMRRE.
RPT_TRIG_* fits the PFCP IE (24 bits); those extra kernel-only flags do not exist on the wire.

Bit positions differ:
Some semantics move between layouts. Example:
	EVETH is bit 15 in the kernel (USAR_TRIG_*), but maps to:
		ReportingTriggers IE: octet 6 bit 5.
		UsageReportTrigger IE: octet 6 bit 8.
Hence the need to map USAR_TRIG_* → RPT_TRIG_* before packing bytes.

Rule of thumb:
Read from kernel with USAR_TRIG_*.
Serialize to PFCP with RPT_TRIG_* (after mapping).

*/

type ReportType int

// 29244-ga0 8.2.21 Report Type
const (
	DLDR ReportType = iota + 1
	USAR
	ERIR
	UPIR
	TMIR
	SESR
	UISR
)

func (t ReportType) String() string {
	str := []string{"", "DLDR", "USAR", "ERIR", "UPIR", "TMIR", "SESR", "UISR"}
	return str[t]
}

type Report interface {
	Type() ReportType
}

type DLDReport struct {
	PDRID  uint16
	Action uint16
	BufPkt []byte
}

func (r DLDReport) Type() ReportType {
	return DLDR
}

type MeasureMethod struct {
	DURAT bool
	VOLUM bool
	EVENT bool
}

type MeasureInformation struct {
	MBQE  bool
	INAM  bool
	RADI  bool
	ISTM  bool
	MNOP  bool
	SSPOC bool
	ASPOC bool
	CIAM  bool
}

type USAReport struct {
	URRID        uint32
	URSEQN       uint32
	USARTrigger  UsageReportTrigger
	VolumMeasure VolumeMeasure
	DuratMeasure DurationMeasure
	QueryUrrRef  uint32
	StartTime    time.Time
	EndTime      time.Time
}

func (r USAReport) Type() ReportType {
	return USAR
}

func (r USAReport) IEsWithinSessReportReq(
	method MeasureMethod, info MeasureInformation,
) []*ie.IE {
	ies := []*ie.IE{
		ie.NewURRID(r.URRID),
		ie.NewURSEQN(r.URSEQN),
		r.USARTrigger.IE(),
	}
	if !r.USARTrigger.START() && !r.USARTrigger.STOPT() && !r.USARTrigger.MACAR() {
		// These IEs shall be present, except if the Usage Report
		// Trigger indicates 'Start of Traffic', 'Stop of Traffic' or 'MAC
		// Addresses Reporting'.
		ies = append(ies, ie.NewStartTime(r.StartTime), ie.NewEndTime(r.EndTime))
	}
	if method.VOLUM {
		r.VolumMeasure.SetFlags(info.MNOP)
		ies = append(ies, r.VolumMeasure.IE())
	}
	if method.DURAT {
		ies = append(ies, r.DuratMeasure.IE())
	}
	return ies
}

func (r USAReport) IEsWithinSessModRsp(
	method MeasureMethod, info MeasureInformation,
) []*ie.IE {
	ies := []*ie.IE{
		ie.NewURRID(r.URRID),
		ie.NewURSEQN(r.URSEQN),
		r.USARTrigger.IE(),
	}
	if !r.USARTrigger.START() && !r.USARTrigger.STOPT() && !r.USARTrigger.MACAR() {
		// These IEs shall be present, except if the Usage Report
		// Trigger indicates 'Start of Traffic', 'Stop of Traffic' or 'MAC
		// Addresses Reporting'.
		ies = append(ies, ie.NewStartTime(r.StartTime), ie.NewEndTime(r.EndTime))
	}
	if method.VOLUM {
		r.VolumMeasure.SetFlags(info.MNOP)
		ies = append(ies, r.VolumMeasure.IE())
	}
	if method.DURAT {
		ies = append(ies, r.DuratMeasure.IE())
	}
	return ies
}

func (r USAReport) IEsWithinSessDelRsp(
	method MeasureMethod, info MeasureInformation,
) []*ie.IE {
	ies := []*ie.IE{
		ie.NewURRID(r.URRID),
		ie.NewURSEQN(r.URSEQN),
		r.USARTrigger.IE(),
	}
	if !r.USARTrigger.START() && !r.USARTrigger.STOPT() && !r.USARTrigger.MACAR() {
		// These IEs shall be present, except if the Usage Report
		// Trigger indicates 'Start of Traffic', 'Stop of Traffic' or 'MAC
		// Addresses Reporting'.
		ies = append(ies, ie.NewStartTime(r.StartTime), ie.NewEndTime(r.EndTime))
	}
	if method.VOLUM {
		r.VolumMeasure.SetFlags(info.MNOP)
		ies = append(ies, r.VolumMeasure.IE())
	}
	if method.DURAT {
		ies = append(ies, r.DuratMeasure.IE())
	}
	return ies
}

// Reporting Triggers IE bits definition (3GPP TS 29.244 Section 8.2.21)
// WNC: CRITICAL - This is the 3-byte PFCP IE layout, NOT the kernel netlink layout!
// The kernel (gtp5g/include/report.h) has additional bits (IMMER, TERMR, MONIT, TEBUR, EMRRE)
// that exist in the 4-byte netlink USAR_TRIGGER but NOT in the 3-byte PFCP Reporting Triggers IE.
//
// PFCP IE (3 bytes = 24 bits, TS 29.244):
//
//	bit 0-6: PERIO, VOLTH, TIMTH, QUHTI, START, STOPT, DROTH
//	bit 7-11: VOLQU, TIMQU, LIUSA, (reserved), (reserved)
//	bit 12-15: EVETH, EVEQU, MACAR, ENVCL
//	bit 16-19: QUVTI, IPMJL, (reserved), (reserved)
//	bit 20-23: UPINT, (reserved), (reserved), (reserved)
//
// Kernel netlink USAR_TRIGGER (4 bytes = 32 bits, gtp5g/include/report.h):
//
//	Includes additional bits: IMMER(7), TERMR(11), MONIT(12), TEBUR(17), EMRRE(20)
//	which shift EVETH from bit 12 (PFCP) to bit 15 (kernel)
const (
	RPT_TRIG_PERIO = 1 << iota // bit 0
	RPT_TRIG_VOLTH             // bit 1
	RPT_TRIG_TIMTH             // bit 2
	RPT_TRIG_QUHTI             // bit 3
	RPT_TRIG_START             // bit 4
	RPT_TRIG_STOPT             // bit 5
	RPT_TRIG_DROTH             // bit 6
	RPT_TRIG_VOLQU             // bit 7 (was bit 8 in kernel)
	RPT_TRIG_TIMQU             // bit 8 (was bit 9 in kernel)
	RPT_TRIG_LIUSA             // bit 9 (was bit 10 in kernel)
	_                          // bit 10 - reserved in PFCP IE
	_                          // bit 11 - reserved in PFCP IE
	RPT_TRIG_EVETH             // bit 12 - WNC: PFCP IE position (kernel has this at bit 15)
	RPT_TRIG_EVEQU             // bit 13 (was bit 16 in kernel)
	RPT_TRIG_MACAR             // bit 14 (same as kernel)
	RPT_TRIG_ENVCL             // bit 15 (was bit 13 in kernel)
	RPT_TRIG_QUVTI             // bit 16 (was bit 19 in kernel)
	RPT_TRIG_IPMJL             // bit 17 (was bit 18 in kernel)
	_                          // bit 18 - reserved in PFCP IE
	_                          // bit 19 - reserved in PFCP IE
	RPT_TRIG_UPINT             // bit 20 (was bit 21 in kernel)
	// bits 21-23 reserved in PFCP IE
)

type ReportingTrigger struct {
	Flags uint32
}

func (r *ReportingTrigger) Unmarshal(b []byte) error {
	if len(b) < 2 {
		return errors.Errorf("ReportingTrigger Unmarshal: less than 2 bytes")
	}
	// slice len might be 2 or 3; enlarge slice to 4 bytes at least
	v := make([]byte, len(b)+2)
	copy(v, b)
	r.Flags = binary.LittleEndian.Uint32(v)
	return nil
}

func (r *ReportingTrigger) IE() *ie.IE {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, r.Flags)
	return ie.NewReportingTriggers(b[:3]...)
}

// WNC: MarshalReportingTriggersIE() serializes ReportingTriggers to PFCP IE format per TS 29.244
// This is used for CreateURR/UpdateURR messages sent to the kernel
// ReportingTriggers has a DIFFERENT bit layout than UsageReportTrigger!
// Eveth is bit 5 of octet 6 (not bit 8 like in UsageReportTrigger)
func (r *ReportingTrigger) MarshalReportingTriggersIE() []byte {
	buf := make([]byte, 2) // ReportingTriggers is only 2 octets

	// WNC: Octet 5 - TS 29.244 Table 7.5.2.2-1
	// bit 8: LIUSA, bit 7: DROTH, bit 6: STOPT, bit 5: START
	// bit 4: QUHTI, bit 3: TIMTH, bit 2: VOLTH, bit 1: PERIO
	if r.Flags&RPT_TRIG_LIUSA != 0 {
		buf[0] |= 0x80
	}
	if r.Flags&RPT_TRIG_DROTH != 0 {
		buf[0] |= 0x40
	}
	if r.Flags&RPT_TRIG_STOPT != 0 {
		buf[0] |= 0x20
	}
	if r.Flags&RPT_TRIG_START != 0 {
		buf[0] |= 0x10
	}
	if r.Flags&RPT_TRIG_QUHTI != 0 {
		buf[0] |= 0x08
	}
	if r.Flags&RPT_TRIG_TIMTH != 0 {
		buf[0] |= 0x04
	}
	if r.Flags&RPT_TRIG_VOLTH != 0 {
		buf[0] |= 0x02
	}
	if r.Flags&RPT_TRIG_PERIO != 0 {
		buf[0] |= 0x01
	}

	// WNC: Octet 6 - TS 29.244 Table 7.5.2.2-1
	// bit 8: QUVTI, bit 7: IPMJL, bit 6: EVEQU, bit 5: EVETH
	// bit 4: MACAR, bit 3: ENVCL, bit 2: TIMQU, bit 1: VOLQU
	if r.Flags&RPT_TRIG_QUVTI != 0 {
		buf[1] |= 0x80
	}
	if r.Flags&RPT_TRIG_IPMJL != 0 {
		buf[1] |= 0x40
	}
	if r.Flags&RPT_TRIG_EVEQU != 0 {
		buf[1] |= 0x20
	}
	if r.Flags&RPT_TRIG_EVETH != 0 {
		buf[1] |= 0x10 // WNC: CRITICAL - Eveth is bit 5 of octet 6 for ReportingTriggers
	}
	if r.Flags&RPT_TRIG_MACAR != 0 {
		buf[1] |= 0x08
	}
	if r.Flags&RPT_TRIG_ENVCL != 0 {
		buf[1] |= 0x04
	}
	if r.Flags&RPT_TRIG_TIMQU != 0 {
		buf[1] |= 0x02
	}
	if r.Flags&RPT_TRIG_VOLQU != 0 {
		buf[1] |= 0x01
	}

	return buf
}

func (r *ReportingTrigger) PERIO() bool {
	return r.Flags&RPT_TRIG_PERIO != 0
}

func (r *ReportingTrigger) VOLTH() bool {
	return r.Flags&RPT_TRIG_VOLTH != 0
}

func (r *ReportingTrigger) TIMTH() bool {
	return r.Flags&RPT_TRIG_TIMTH != 0
}

func (r *ReportingTrigger) QUHTI() bool {
	return r.Flags&RPT_TRIG_QUHTI != 0
}

func (r *ReportingTrigger) START() bool {
	return r.Flags&RPT_TRIG_START != 0
}

func (r *ReportingTrigger) STOPT() bool {
	return r.Flags&RPT_TRIG_STOPT != 0
}

func (r *ReportingTrigger) DROTH() bool {
	return r.Flags&RPT_TRIG_DROTH != 0
}

func (r *ReportingTrigger) LIUSA() bool {
	return r.Flags&RPT_TRIG_LIUSA != 0
}

func (r *ReportingTrigger) VOLQU() bool {
	return r.Flags&RPT_TRIG_VOLQU != 0
}

func (r *ReportingTrigger) TIMQU() bool {
	return r.Flags&RPT_TRIG_TIMQU != 0
}

func (r *ReportingTrigger) ENVCL() bool {
	return r.Flags&RPT_TRIG_ENVCL != 0
}

func (r *ReportingTrigger) MACAR() bool {
	return r.Flags&RPT_TRIG_MACAR != 0
}

func (r *ReportingTrigger) EVETH() bool {
	return r.Flags&RPT_TRIG_EVETH != 0
}

func (r *ReportingTrigger) EVEQU() bool {
	return r.Flags&RPT_TRIG_EVEQU != 0
}

func (r *ReportingTrigger) IPMJL() bool {
	return r.Flags&RPT_TRIG_IPMJL != 0
}

func (r *ReportingTrigger) QUVTI() bool {
	return r.Flags&RPT_TRIG_QUVTI != 0
}

func (r *ReportingTrigger) UPINT() bool {
	return r.Flags&RPT_TRIG_UPINT != 0
}

/*
	WNC: Usage Report Trigger IE bits definition

- Purpose
  - Defines PFCP report types and structures used by the UPF to build Session Report Requests (especially Usage Reports, USAR).
  - Translates and serializes reporting trigger bits between kernel netlink (USAR_TRIG_*) and PFCP IE layouts.
*/
const (
	USAR_TRIG_PERIO = 1 << iota
	USAR_TRIG_VOLTH
	USAR_TRIG_TIMTH
	USAR_TRIG_QUHTI
	USAR_TRIG_START
	USAR_TRIG_STOPT
	USAR_TRIG_DROTH
	USAR_TRIG_IMMER
	USAR_TRIG_VOLQU
	USAR_TRIG_TIMQU
	USAR_TRIG_LIUSA
	USAR_TRIG_TERMR
	USAR_TRIG_MONIT
	USAR_TRIG_ENVCL
	USAR_TRIG_MACAR
	USAR_TRIG_EVETH
	USAR_TRIG_EVEQU
	USAR_TRIG_TEBUR
	USAR_TRIG_IPMJL
	USAR_TRIG_QUVTI
	USAR_TRIG_EMRRE
	USAR_TRIG_UPINT
)

type UsageReportTrigger struct {
	Flags uint32
}

// WNC: SetReportingTrigger maps kernel USAR_TRIGGER bits to PFCP Reporting Trigger bits
// CRITICAL: This function translates from kernel netlink layout to PFCP IE layout.
//
// Kernel netlink USAR_TRIGGER (4 bytes = 32 bits, gtp5g/include/report.h):
//
//	EVETH is at bit 15 (0x00008000)
//	Includes extra bits: IMMER(7), TERMR(11), MONIT(12), TEBUR(17), EMRRE(20)
//
// PFCP Reporting Triggers IE (3 bytes = 24 bits, TS 29.244):
//
//	EVETH is at bit 12 (0x1000)
//	Does NOT include the 5 kernel-specific bits
//
// This function receives kernel trigger bits (r) and sets PFCP trigger bits (t.Flags)
func (t *UsageReportTrigger) SetReportingTrigger(r uint32) {
	switch r {
	case USAR_TRIG_PERIO:
		t.Flags |= RPT_TRIG_PERIO
	case USAR_TRIG_VOLTH:
		t.Flags |= RPT_TRIG_VOLTH
	case USAR_TRIG_TIMTH:
		t.Flags |= RPT_TRIG_TIMTH
	case USAR_TRIG_QUHTI:
		t.Flags |= RPT_TRIG_QUHTI
	case USAR_TRIG_START:
		t.Flags |= RPT_TRIG_START
	case USAR_TRIG_STOPT:
		t.Flags |= RPT_TRIG_STOPT
	case USAR_TRIG_DROTH:
		t.Flags |= RPT_TRIG_DROTH
	case USAR_TRIG_VOLQU:
		t.Flags |= RPT_TRIG_VOLQU
	case USAR_TRIG_TIMQU:
		t.Flags |= RPT_TRIG_TIMQU
	case USAR_TRIG_LIUSA:
		t.Flags |= RPT_TRIG_LIUSA
	case USAR_TRIG_ENVCL:
		t.Flags |= RPT_TRIG_ENVCL
	case USAR_TRIG_MACAR:
		t.Flags |= RPT_TRIG_MACAR
	case USAR_TRIG_EVETH:
		// WNC: CRITICAL MAPPING - kernel bit 15 (0x00008000) → PFCP bit 12 (0x1000)
		t.Flags |= RPT_TRIG_EVETH
	case USAR_TRIG_EVEQU:
		t.Flags |= RPT_TRIG_EVEQU
	case USAR_TRIG_IPMJL:
		t.Flags |= RPT_TRIG_IPMJL
	case USAR_TRIG_QUVTI:
		t.Flags |= RPT_TRIG_QUVTI
	case USAR_TRIG_UPINT:
		t.Flags |= RPT_TRIG_UPINT
	}
}

// WNC: IE() serializes UsageReportTrigger to PFCP IE format per TS 29.244
// This converts from PFCP RPT_TRIG bits (already translated from kernel USAR_TRIGGER)
// to the proper PFCP UsageReportTrigger octet layout
// CRITICAL: t.Flags contains RPT_TRIG_* constants (NOT USAR_TRIG_* constants!)
func (t *UsageReportTrigger) IE() *ie.IE {
	buf := make([]byte, 3)

	// WNC: Octet 5 - TS 29.244 Table 7.5.2.3-2
	// bit 8: LIUSA, bit 7: DROTH, bit 6: STOPT, bit 5: START
	// bit 4: QUHTI, bit 3: TIMTH, bit 2: VOLTH, bit 1: PERIO
	if t.Flags&RPT_TRIG_LIUSA != 0 {
		buf[0] |= 0x80
	}
	if t.Flags&RPT_TRIG_DROTH != 0 {
		buf[0] |= 0x40
	}
	if t.Flags&RPT_TRIG_STOPT != 0 {
		buf[0] |= 0x20
	}
	if t.Flags&RPT_TRIG_START != 0 {
		buf[0] |= 0x10
	}
	if t.Flags&RPT_TRIG_QUHTI != 0 {
		buf[0] |= 0x08
	}
	if t.Flags&RPT_TRIG_TIMTH != 0 {
		buf[0] |= 0x04
	}
	if t.Flags&RPT_TRIG_VOLTH != 0 {
		buf[0] |= 0x02
	}
	if t.Flags&RPT_TRIG_PERIO != 0 {
		buf[0] |= 0x01
	}

	// WNC: Octet 6 - TS 29.244 Table 7.5.2.3-2
	// bit 8: EVETH, bit 7: IPMJL, bit 6: EVEQU, bit 5: ENVCL
	// bit 4: MACAR, bit 3: (reserved), bit 2: TIMQU, bit 1: VOLQU
	if t.Flags&RPT_TRIG_EVETH != 0 {
		buf[1] |= 0x80 // WNC: CRITICAL - Eveth is bit 8 of octet 6 for UsageReportTrigger
	}
	if t.Flags&RPT_TRIG_IPMJL != 0 {
		buf[1] |= 0x40
	}
	if t.Flags&RPT_TRIG_EVEQU != 0 {
		buf[1] |= 0x20
	}
	if t.Flags&RPT_TRIG_ENVCL != 0 {
		buf[1] |= 0x10
	}
	if t.Flags&RPT_TRIG_MACAR != 0 {
		buf[1] |= 0x08
	}
	// bit 3 is reserved in PFCP IE
	if t.Flags&RPT_TRIG_TIMQU != 0 {
		buf[1] |= 0x02
	}
	if t.Flags&RPT_TRIG_VOLQU != 0 {
		buf[1] |= 0x01
	}

	// WNC: Octet 7 - TS 29.244 Table 7.5.2.3-2
	// bit 8: (reserved), bit 7: (reserved), bit 6: (reserved), bit 5: UPINT
	// bit 4: QUVTI, bit 3: (reserved), bit 2: (reserved), bit 1: (reserved)
	if t.Flags&RPT_TRIG_UPINT != 0 {
		buf[2] |= 0x10
	}
	if t.Flags&RPT_TRIG_QUVTI != 0 {
		buf[2] |= 0x08
	}
	// bits 1-3, 6-8 are reserved in PFCP IE

	// WNC: Log the PFCP octets we're sending in the Session Report Request
	logger.PfcpLog.Infof("[UPF][PFCP] WNC: UsageReportTrigger flags=0x%08x → octets [%02x %02x %02x] (expect oct6 bit 0x80 for Eveth)",
		t.Flags, buf[0], buf[1], buf[2])

	return ie.NewUsageReportTrigger(buf...)
}

func (t *UsageReportTrigger) PERIO() bool {
	return t.Flags&USAR_TRIG_PERIO != 0
}

func (t *UsageReportTrigger) VOLTH() bool {
	return t.Flags&USAR_TRIG_VOLTH != 0
}

func (t *UsageReportTrigger) TIMTH() bool {
	return t.Flags&USAR_TRIG_TIMTH != 0
}

func (t *UsageReportTrigger) QUHTI() bool {
	return t.Flags&USAR_TRIG_QUHTI != 0
}

func (t *UsageReportTrigger) START() bool {
	return t.Flags&USAR_TRIG_START != 0
}

func (t *UsageReportTrigger) STOPT() bool {
	return t.Flags&USAR_TRIG_STOPT != 0
}

func (t *UsageReportTrigger) DROTH() bool {
	return t.Flags&USAR_TRIG_DROTH != 0
}

func (t *UsageReportTrigger) IMMER() bool {
	return t.Flags&USAR_TRIG_IMMER != 0
}

func (t *UsageReportTrigger) VOLQU() bool {
	return t.Flags&USAR_TRIG_VOLQU != 0
}

func (t *UsageReportTrigger) TIMQU() bool {
	return t.Flags&USAR_TRIG_TIMQU != 0
}

func (t *UsageReportTrigger) LIUSA() bool {
	return t.Flags&USAR_TRIG_LIUSA != 0
}

func (t *UsageReportTrigger) TERMR() bool {
	return t.Flags&USAR_TRIG_TERMR != 0
}

func (t *UsageReportTrigger) MONIT() bool {
	return t.Flags&USAR_TRIG_MONIT != 0
}

func (t *UsageReportTrigger) ENVCL() bool {
	return t.Flags&USAR_TRIG_ENVCL != 0
}

func (t *UsageReportTrigger) MACAR() bool {
	return t.Flags&USAR_TRIG_MACAR != 0
}

func (t *UsageReportTrigger) EVETH() bool {
	return t.Flags&USAR_TRIG_EVETH != 0
}

func (t *UsageReportTrigger) EVEQU() bool {
	return t.Flags&USAR_TRIG_EVEQU != 0
}

func (t *UsageReportTrigger) TEBUR() bool {
	return t.Flags&USAR_TRIG_TEBUR != 0
}

func (t *UsageReportTrigger) IPMJL() bool {
	return t.Flags&USAR_TRIG_IPMJL != 0
}

func (t *UsageReportTrigger) QUVTI() bool {
	return t.Flags&USAR_TRIG_QUVTI != 0
}

func (t *UsageReportTrigger) EMRRE() bool {
	return t.Flags&USAR_TRIG_EMRRE != 0
}

func (t *UsageReportTrigger) UPINT() bool {
	return t.Flags&USAR_TRIG_UPINT != 0
}

// Volume Measurement IE Flag bits definition
const (
	TOVOL uint8 = 1 << iota
	ULVOL
	DLVOL
	TONOP
	ULNOP
	DLNOP
)

type VolumeMeasure struct {
	Flags          uint8
	TotalVolume    uint64
	UplinkVolume   uint64
	DownlinkVolume uint64
	TotalPktNum    uint64
	UplinkPktNum   uint64
	DownlinkPktNum uint64
}

func (m *VolumeMeasure) SetFlags(mnop bool) {
	m.Flags |= (TOVOL | ULVOL | DLVOL)
	if mnop {
		m.Flags |= (TONOP | ULNOP | DLNOP)
	}
}

func (m *VolumeMeasure) IE() *ie.IE {
	return ie.NewVolumeMeasurement(
		m.Flags,
		m.TotalVolume,
		m.UplinkVolume,
		m.DownlinkVolume,
		m.TotalPktNum,
		m.UplinkPktNum,
		m.DownlinkPktNum,
	)
}

type DurationMeasure struct {
	DurationValue uint64
}

func (m *DurationMeasure) IE() *ie.IE {
	return ie.NewDurationMeasurement(time.Duration(m.DurationValue))
}

// Apply Action IE bits definition
const (
	APPLY_ACT_DROP = 1 << iota
	APPLY_ACT_FORW
	APPLY_ACT_BUFF
	APPLY_ACT_NOCP
	APPLY_ACT_DUPL
	APPLY_ACT_IPMA
	APPLY_ACT_IPMD
	APPLY_ACT_DFRT
	APPLY_ACT_EDRT
	APPLY_ACT_BDPN
	APPLY_ACT_DDPN
	APPLY_ACT_FSSM
	APPLY_ACT_MBSU
)

type ApplyAction struct {
	Flags uint16
}

func (a *ApplyAction) Unmarshal(b []byte) error {
	if len(b) < 1 {
		return errors.Errorf("ApplyAction Unmarshal: less than 1 bytes")
	}

	// slice len might be 1 or 2; enlarge slice to 2 bytes at least
	v := make([]byte, max(2, len(b)))
	copy(v, b)
	a.Flags = binary.LittleEndian.Uint16(v)
	return nil
}

func (a *ApplyAction) DROP() bool {
	return a.Flags&APPLY_ACT_DROP != 0
}

func (a *ApplyAction) FORW() bool {
	return a.Flags&APPLY_ACT_FORW != 0
}

func (a *ApplyAction) BUFF() bool {
	return a.Flags&APPLY_ACT_BUFF != 0
}

func (a *ApplyAction) NOCP() bool {
	return a.Flags&APPLY_ACT_NOCP != 0
}

func (a *ApplyAction) DUPL() bool {
	return a.Flags&APPLY_ACT_DUPL != 0
}

func (a *ApplyAction) IPMA() bool {
	return a.Flags&APPLY_ACT_IPMA != 0
}

func (a *ApplyAction) IPMD() bool {
	return a.Flags&APPLY_ACT_IPMD != 0
}

func (a *ApplyAction) DFRT() bool {
	return a.Flags&APPLY_ACT_DFRT != 0
}

func (a *ApplyAction) EDRT() bool {
	return a.Flags&APPLY_ACT_EDRT != 0
}

func (a *ApplyAction) BDPN() bool {
	return a.Flags&APPLY_ACT_BDPN != 0
}

func (a *ApplyAction) DDPN() bool {
	return a.Flags&APPLY_ACT_DDPN != 0
}

func (a *ApplyAction) FSSM() bool {
	return a.Flags&APPLY_ACT_FSSM != 0
}

func (a *ApplyAction) MBSU() bool {
	return a.Flags&APPLY_ACT_MBSU != 0
}

type SessReport struct {
	SEID    uint64
	Reports []Report
}

type BufInfo struct {
	SEID  uint64
	PDRID uint16
}
