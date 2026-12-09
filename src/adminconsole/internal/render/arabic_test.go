package render

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// A page read in Arabic writes its dates day/month/year on a 24-hour clock, with Western digits and
// no letters (#667 decisions 6 and 9), and its relative times with قبل before them, as the browser's
// own Arabic data writes them, each space a no-break space: 1 and 2 say their count in words ("قبل
// دقيقة واحدة", "قبل دقيقتين"), and every other count writes its digit in the form of its plural
// category, 3 to 10 and 103 few, 11 to 99 many, 100 to 102 other (decision 7).
func TestArabic_DatesAndRelativeTimes(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "ar-EG")
	now := time.Date(2026, time.October, 24, 16, 5, 0, 0, time.UTC)
	assert.Equal(t, "24/10/2026 16:05", formatDateTime(ctx, &now))
	midnight := time.Date(2026, time.January, 2, 0, 7, 0, 0, time.UTC)
	assert.Equal(t, "02/01/2026 00:07", formatDateTime(ctx, &midnight))
	day := 24 * time.Hour
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{-time.Minute, "الآن"},
		{0, "الآن"},
		{time.Second / 2, "الآن"},
		{time.Second, "قبل ثانية واحدة"},
		{2 * time.Second, "قبل ثانيتين"},
		{3 * time.Second, "قبل 3 ثوانٍ"},
		{11 * time.Second, "قبل 11 ثانية"},
		{time.Minute, "قبل دقيقة واحدة"},
		{2 * time.Minute, "قبل دقيقتين"},
		{3 * time.Minute, "قبل 3 دقائق"},
		{11 * time.Minute, "قبل 11 دقيقة"},
		{time.Hour, "قبل ساعة واحدة"},
		{2 * time.Hour, "قبل ساعتين"},
		{3 * time.Hour, "قبل 3 ساعات"},
		{11 * time.Hour, "قبل 11 ساعة"},
		{day, "قبل يوم واحد"},
		{2 * day, "قبل يومين"},
		{3 * day, "قبل 3 أيام"},
		{11 * day, "قبل 11 يومًا"},
		{100 * day, "قبل 100 يوم"},
		{101 * day, "قبل 101 يوم"},
		{102 * day, "قبل 102 يوم"},
		{103 * day, "قبل 103 أيام"},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			then := now.Add(-tc.age)
			assert.Equal(t, strings.ReplaceAll(tc.want, " ", " "), formatSince(ctx, &then, now))
		})
	}
}
