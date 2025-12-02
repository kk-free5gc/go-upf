package logger

import (
	"github.com/sirupsen/logrus"

	logger_util "github.com/free5gc/util/logger"
)

var (
	Log             *logrus.Logger
	NfLog           *logrus.Entry
	MainLog         *logrus.Entry
	CfgLog          *logrus.Entry
	PfcpLog         *logrus.Entry
	BuffLog         *logrus.Entry
	PerioLog        *logrus.Entry
	FwderLog        *logrus.Entry
	enableWncTrace  bool
)

func init() {
	fieldsOrder := []string{
		logger_util.FieldNF,
		logger_util.FieldCategory,
		logger_util.FieldListenAddr,
		logger_util.FieldPFCPTxTransaction,
		logger_util.FieldPFCPRxTransaction,
		logger_util.FieldControlPlaneNodeID,
		logger_util.FieldControlPlaneSEID,
		logger_util.FieldUserPlaneSEID,
	}
	Log = logger_util.New(fieldsOrder)
	NfLog = Log.WithField(logger_util.FieldNF, "UPF")
	MainLog = NfLog.WithField(logger_util.FieldCategory, "Main")
	CfgLog = NfLog.WithField(logger_util.FieldCategory, "CFG")
	PfcpLog = NfLog.WithField(logger_util.FieldCategory, "PFCP")
	BuffLog = NfLog.WithField(logger_util.FieldCategory, "BUFF")
	PerioLog = NfLog.WithField(logger_util.FieldCategory, "Perio")
	FwderLog = NfLog.WithField(logger_util.FieldCategory, "FWD")
}

// WNC: SetLevel sets the logging level, including support for wnc_trace
func SetLevel(level string) {
	enableWncTrace = false // WNC: Default to false
	if level == "wnc_trace" {
		enableWncTrace = true
		Log.SetLevel(logrus.TraceLevel)
	} else {
		// WNC: Let logrus handle standard log levels
		if lvl, err := logrus.ParseLevel(level); err == nil {
			Log.SetLevel(lvl)
		} else {
			Log.SetLevel(logrus.InfoLevel)
		}
	}
}

// WNC: WncTracef logs at trace level only when wnc_trace is enabled
func WncTracef(format string, args ...interface{}) {
	if enableWncTrace {
		Log.Tracef(format, args...)
	}
}

// WNC: WncTraceln logs at trace level only when wnc_trace is enabled
func WncTraceln(args ...interface{}) {
	if enableWncTrace {
		Log.Traceln(args...)
	}
}
