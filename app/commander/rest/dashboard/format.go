package dashboard

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

var byteUnits = []string{"B", "KB", "MB", "GB", "TB", "PB"}

// formatBytes writes n in binary units with up to three significant digits.
func formatBytes(n float64) string {
	sign := ""
	if n < 0 {
		sign, n = "-", -n
	}
	i := 0
	for n >= 1024 && i < len(byteUnits)-1 {
		n /= 1024
		i++
	}
	digits := 0
	switch {
	case i == 0:
	case n < 10:
		digits = 2
	case n < 100:
		digits = 1
	}
	s := strconv.FormatFloat(n, 'f', digits, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return sign + s + " " + byteUnits[i]
}

func formatSpeed(n float64) string { return formatBytes(n) + "/s" }

func formatDuration(d time.Duration) string {
	s := max(int64(d/time.Second), 0)
	days, hours, minutes := s/86400, s%86400/3600, s%3600/60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, minutes)
	case minutes > 0:
		return fmt.Sprintf("%dm %ds", minutes, s%60)
	}
	return fmt.Sprintf("%ds", s)
}

// formatCount groups the digits of n by thousands.
func formatCount(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func formatClock(t time.Time) string { return t.Local().Format("15:04:05") }
