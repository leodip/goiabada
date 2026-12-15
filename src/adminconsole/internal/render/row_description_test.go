package render

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFirstStrongDirection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"empty defaults ltr", "", "ltr"},
		{"digits and punctuation only defaults ltr", "123!\n456?\n789", "ltr"},
		{"latin first", "Hello مرحبا", "ltr"},
		{"arabic first", "مرحبا Hello", "rtl"},
		{"hebrew after digits and breaks", "123!\n456!\n789!\nשלום", "rtl"},
		{"arabic after digits and breaks", "123!\n456!\n789!\nمرحبا", "rtl"},
		{"arabic tatweel after digits and breaks", "1.\n2.\n3.\n\u0640مرحبا", "rtl"},
		{"latin after digits and breaks", "123!\n456!\n789!\nNorth", "ltr"},
		{"arabic-indic digits before latin", "٠١٢٣\nHello", "ltr"},
		{"arabic-indic digits before arabic", "٠١٢٣\nمرحبا", "rtl"},
		{"rlm before latin", "\u200FHello", "rtl"},
		{"lrm before arabic", "\u200Eمرحبا", "ltr"},
		{"alm before latin", "\u061CHello", "rtl"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, FirstStrongDirection(tc.input))
		})
	}
}

func TestSplitRowDescription(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input string
		want  RowDescription
	}{
		{
			name:  "empty",
			input: "",
			want:  RowDescription{},
		},
		{
			name:  "single line stays unsplit with bare direction",
			input: "Orders API",
			want:  RowDescription{Preview: "Orders API"},
		},
		{
			name:  "three lines with mixed endings stay unsplit",
			input: "One\r\nTwo\rThree",
			want:  RowDescription{Preview: "One\nTwo\nThree"},
		},
		{
			name:  "three lines with blank middle line stay unsplit",
			input: "One\n\nThree",
			want:  RowDescription{Preview: "One\n\nThree"},
		},
		{
			name:  "four lines with mixed endings split with ltr direction",
			input: "North\nSouth\r\nEast\rWest",
			want: RowDescription{
				Preview: "North\nSouth\nEast",
				Rest:    "West",
				HasMore: true,
				Dir:     "ltr",
			},
		},
		{
			name:  "blank fourth line followed by line five preserves leading LF in rest",
			input: "One\nTwo\nThree\n\nFive",
			want: RowDescription{
				Preview: "One\nTwo\nThree",
				Rest:    "\nFive",
				HasMore: true,
				Dir:     "ltr",
			},
		},
		{
			name:  "trailing break after third line counts as fourth logical line",
			input: "One\nTwo\nThree\n",
			want: RowDescription{
				Preview: "One\nTwo\nThree",
				Rest:    "",
				HasMore: true,
				Dir:     "ltr",
			},
		},
		{
			name:  "first strong RTL character after split sets rtl across both parts",
			input: "123!\n456!\n789!\nمرحبا بالعالم",
			want: RowDescription{
				Preview: "123!\n456!\n789!",
				Rest:    "مرحبا بالعالم",
				HasMore: true,
				Dir:     "rtl",
			},
		},
		{
			name:  "first strong RTL character before split keeps rtl on Latin remainder",
			input: "مرحبا\n123\n456\n789 (v2)",
			want: RowDescription{
				Preview: "مرحبا\n123\n456",
				Rest:    "789 (v2)",
				HasMore: true,
				Dir:     "rtl",
			},
		},
		{
			name:  "100 breaks split into 3 blank preview lines and 98 blank rest lines",
			input: strings.Repeat("\n", 100),
			want: RowDescription{
				Preview: "\n\n",
				Rest:    strings.Repeat("\n", 97),
				HasMore: true,
				Dir:     "ltr",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := SplitRowDescription(tc.input)
			assert.Equal(t, tc.want, got)
			if got.HasMore {
				assert.Equal(t, NormalizeDescriptionLineEndings(tc.input), got.Preview+"\n"+got.Rest,
					"split must partition normalized text without dropping or repeating content")
			}
		})
	}
}
