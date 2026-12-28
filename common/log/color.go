package log

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// ColorMessage is a Message that can also be written for a terminal.
type ColorMessage interface {
	Message
	// ColorString is String with escape sequences for colors in it.
	ColorString() string
}

const (
	colorRed    = "31"
	colorYellow = "33"
	colorCyan   = "36"
	colorGray   = "90"
)

func severityColor(s Severity) string {
	switch s {
	case Severity_Error:
		return colorRed
	case Severity_Warning:
		return colorYellow
	case Severity_Info:
		return colorCyan
	case Severity_Debug:
		return colorGray
	default:
		return ""
	}
}

// idColors are colors of the 256-color palette that can be read on a dark
// background and on a light one, and be told from each other.
var idColors = [...]string{
	"32", "33", "36", "38", "63", "67", "70", "72", "97", "99", "101", "107",
	"130", "132", "133", "136", "139", "161", "166", "168", "170", "172", "173", "203",
}

// writeID writes the ID of a connection, in a color that is the same for all
// lines of the connection.
func writeID(builder *strings.Builder, color bool, id uint32) {
	writeColored(builder, color, "38;5;"+idColors[id%uint32(len(idColors))], strconv.FormatUint(uint64(id), 10))
}

func writeColored(builder *strings.Builder, color bool, code, text string) {
	if !color || code == "" {
		builder.WriteString(text)
		return
	}
	builder.WriteString("\x1b[")
	builder.WriteString(code)
	builder.WriteByte('m')
	builder.WriteString(text)
	builder.WriteString("\x1b[0m")
}

// supportsColor returns whether f is a terminal that shows colors, and whose
// user did not ask for none (https://no-color.org).
func supportsColor(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return term.IsTerminal(int(f.Fd())) && enableColor(f)
}
