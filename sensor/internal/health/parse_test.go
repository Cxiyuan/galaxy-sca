package health

import (
	"strings"
	"testing"
)

func TestHealthParseCaptureLossCommaSeparator(t *testing.T) {
	data := []byte("#separator ,\n#fields,ts,gaps,acks,percent_lost\n1766793600.000000,4,100,0.04\n")

	record, warnings, err := parseCaptureLoss(data)
	if err != nil {
		t.Fatalf("parseCaptureLoss: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want empty", warnings)
	}
	if record.percentLost != 0.04 {
		t.Errorf("percentLost = %v, want 0.04", record.percentLost)
	}
	if record.gaps != 4 {
		t.Errorf("gaps = %d, want 4", record.gaps)
	}
	if record.acks != 100 {
		t.Errorf("acks = %d, want 100", record.acks)
	}
}

func TestHealthParseCaptureLossKeepsLastValidRow(t *testing.T) {
	data := []byte("#fields\tts\tgaps\tacks\tpercent_lost\n1766793600.000000\t1\t10\t0.001\n1766793601.000000\tbad\t20\t0.002\n")

	record, warnings, err := parseCaptureLoss(data)
	if err != nil {
		t.Fatalf("parseCaptureLoss: %v", err)
	}
	if len(warnings) != 1 {
		t.Errorf("warnings = %v, want one malformed-row warning", warnings)
	}
	if record.percentLost != 0.001 || record.gaps != 1 || record.acks != 10 {
		t.Errorf("record = %+v, want the last valid row {0.001 1 10}", record)
	}
}

func TestHealthParseCaptureLossEmptyAndHeaderOnly(t *testing.T) {
	if _, _, err := parseCaptureLoss(nil); err == nil || !strings.Contains(err.Error(), "#fields") {
		t.Errorf("empty log error = %v, want a missing #fields error", err)
	}

	headerOnly := []byte("#fields\tts\tgaps\tacks\tpercent_lost\n")
	if _, _, err := parseCaptureLoss(headerOnly); err == nil || !strings.Contains(err.Error(), "no data rows") {
		t.Errorf("header-only log error = %v, want a no data rows error", err)
	}
}

func TestHealthParseCaptureLossMissingFields(t *testing.T) {
	data := []byte("#fields\tts\tgaps\tacks\n1766793600.000000\t1\t10\n")

	_, _, err := parseCaptureLoss(data)
	if err == nil {
		t.Fatal("parseCaptureLoss error = nil, want a missing field error")
	}
	if !strings.Contains(err.Error(), "percent_lost") {
		t.Errorf("error = %v, want percent_lost in the message", err)
	}
}

func TestHealthParseZeekFloatRejectsNonFinite(t *testing.T) {
	for _, value := range []string{"NaN", "nan", "Inf", "+Inf", "-Inf", "Infinity", "-Infinity"} {
		t.Run(value, func(t *testing.T) {
			_, err := parseZeekFloat(value)
			if err == nil {
				t.Fatalf("parseZeekFloat(%q) error = nil, want a not-finite error", value)
			}
			if !strings.Contains(err.Error(), "not finite") {
				t.Errorf("parseZeekFloat(%q) error = %v, want a not-finite error", value, err)
			}
		})
	}
}

func TestHealthParseZeekFloatAcceptsFinite(t *testing.T) {
	tests := []struct {
		value string
		want  float64
	}{
		{value: "0.004", want: 0.004},
		{value: "-1.5", want: -1.5},
		{value: "1e-3", want: 0.001},
		{value: "-", want: 0},
		{value: "(empty)", want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			got, err := parseZeekFloat(tt.value)
			if err != nil {
				t.Fatalf("parseZeekFloat(%q) error = %v", tt.value, err)
			}
			if got != tt.want {
				t.Errorf("parseZeekFloat(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestHealthParseCaptureLossNonFiniteRowKeepsValidRecord(t *testing.T) {
	data := []byte("#fields\tts\tgaps\tacks\tpercent_lost\n1766793600.000000\t1\t10\t0.001\n1766793601.000000\t2\t20\tNaN\n")

	record, warnings, err := parseCaptureLoss(data)
	if err != nil {
		t.Fatalf("parseCaptureLoss: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "not finite") {
		t.Fatalf("warnings = %v, want one not-finite warning", warnings)
	}
	if record.percentLost != 0.001 || record.gaps != 1 || record.acks != 10 {
		t.Errorf("record = %+v, want the last finite row {0.001 1 10}", record)
	}
}

func TestHealthParseCaptureLossAllNonFiniteRows(t *testing.T) {
	data := []byte("#fields\tts\tgaps\tacks\tpercent_lost\n1766793600.000000\t1\t10\t+Inf\n1766793601.000000\t2\t20\tNaN\n")

	_, warnings, err := parseCaptureLoss(data)
	if err == nil {
		t.Fatal("parseCaptureLoss error = nil, want a no data rows error")
	}
	if !strings.Contains(err.Error(), "no data rows") {
		t.Errorf("error = %v, want a no data rows error", err)
	}
	if len(warnings) != 2 {
		t.Fatalf("warnings = %v, want two not-finite warnings", warnings)
	}
	for _, warning := range warnings {
		if !strings.Contains(warning, "not finite") {
			t.Errorf("warning = %q, want a not-finite message", warning)
		}
	}
}

func TestHealthParseSuricataCountersNumericStrings(t *testing.T) {
	data := []byte(`{
		"message": {
			"capture.kernel_packets": "123",
			"capture.kernel_drops": 0,
			"capture.errors": "7",
			"decoder.afpacket.trunc_pkt": 1,
			"tcp.reassembly_gap": 2
		}
	}`)

	values, issues, err := parseSuricataCounters(data)
	if err != nil {
		t.Fatalf("parseSuricataCounters: %v", err)
	}
	if len(issues) != 0 {
		t.Errorf("issues = %v, want empty", issues)
	}
	if values["capture.kernel_packets"] != 123 {
		t.Errorf("kernel_packets = %d, want 123", values["capture.kernel_packets"])
	}
	if values["capture.errors"] != 7 {
		t.Errorf("capture.errors = %d, want 7", values["capture.errors"])
	}
}

func TestHealthParseSuricataCountersRejectsBadJSON(t *testing.T) {
	if _, _, err := parseSuricataCounters([]byte(`{"message":`)); err == nil {
		t.Error("malformed JSON: error = nil, want a parse error")
	}
	if _, _, err := parseSuricataCounters(nil); err == nil {
		t.Error("empty output: error = nil, want an error")
	}
	if _, _, err := parseSuricataCounters([]byte(`[]`)); err == nil {
		t.Error("top-level array: error = nil, want an error")
	}
}

func TestHealthParseEthtoolStats(t *testing.T) {
	data := []byte("NIC statistics:\n     rx_packets: 10\n     rx_dropped: 2\n     rx_over_errors: 0x10\n     rx_errors_bad: nope\n")

	drops, issues, err := parseEthtoolStats(data)
	if err != nil {
		t.Fatalf("parseEthtoolStats: %v", err)
	}
	if len(drops) != 2 {
		t.Errorf("drops = %v, want two parsable counters", drops)
	}
	if drops["rx_dropped"] != 2 {
		t.Errorf("rx_dropped = %d, want 2", drops["rx_dropped"])
	}
	if drops["rx_over_errors"] != 16 {
		t.Errorf("rx_over_errors = %d, want 16", drops["rx_over_errors"])
	}
	if len(issues) != 1 || !strings.Contains(issues[0], "rx_errors_bad") {
		t.Errorf("issues = %v, want one rx_errors_bad issue", issues)
	}
}

func TestHealthParseEthtoolStatsNoDropCounters(t *testing.T) {
	tests := []struct {
		name       string
		data       string
		want       []string
		wantIssues int
	}{
		{
			name:       "empty output",
			data:       "",
			want:       []string{"no drop/miss/error counters found"},
			wantIssues: 1,
		},
		{
			name:       "unrelated counters only",
			data:       "NIC statistics:\n     rx_packets: 10\n     tx_bytes: 20\n",
			want:       []string{"no drop/miss/error counters found"},
			wantIssues: 1,
		},
		{
			name:       "only malformed counters",
			data:       "NIC statistics:\n     rx_dropped: nope\n",
			want:       []string{"counter rx_dropped", "no parsable drop/miss/error counters"},
			wantIssues: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			drops, issues, err := parseEthtoolStats([]byte(tt.data))
			if err != nil {
				t.Fatalf("parseEthtoolStats: %v", err)
			}
			if drops == nil || len(drops) != 0 {
				t.Errorf("drops = %v, want an empty non-nil map", drops)
			}
			combined := strings.Join(issues, "; ")
			for _, want := range tt.want {
				if !strings.Contains(combined, want) {
					t.Errorf("issues = %v, want an entry containing %q", issues, want)
				}
			}
			if len(issues) != tt.wantIssues {
				t.Errorf("len(issues) = %d, want %d (%v)", len(issues), tt.wantIssues, issues)
			}
		})
	}
}
