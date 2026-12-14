package i18n

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

// JoinSentences joins plain-text sentences with the page's language's sentence separator
// (common.sentence_separator): nothing in Japanese and Simplified Chinese, and a space in every
// other built-in language (#931 decision 1). Joining plain text adds no direction-isolating characters
// on an Arabic page, so its sentences stay byte for byte as they were when code wrote a space.
func TestJoinSentences_UsesTheLanguagesSeparator(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ctx       context.Context
		sentences []string
		want      string
	}{
		{
			name:      "default context uses English space",
			ctx:       context.Background(),
			sentences: []string{"First sentence.", "Second sentence."},
			want:      "First sentence. Second sentence.",
		},
		{
			name:      "English joins three sentences with spaces",
			ctx:       ctxFor("en"),
			sentences: []string{"One.", "Two.", "Three."},
			want:      "One. Two. Three.",
		},
		{
			name:      "Japanese joins sentences with nothing",
			ctx:       ctxFor("ja"),
			sentences: []string{"15 文字以上で入力してください。", "関連のない単語をいくつか組み合わせると、覚えやすく長いパスワードになります。"},
			want:      "15 文字以上で入力してください。関連のない単語をいくつか組み合わせると、覚えやすく長いパスワードになります。",
		},
		{
			name:      "Simplified Chinese joins sentences with nothing",
			ctx:       ctxFor("zh-Hans"),
			sentences: []string{"至少15个字符。", "把几个互不相关的词组合起来，就能得到一个又长又好记的密码。"},
			want:      "至少15个字符。把几个互不相关的词组合起来，就能得到一个又长又好记的密码。",
		},
		{
			name:      "Arabic joins with a plain space and no isolate characters",
			ctx:       ctxFor("ar"),
			sentences: []string{"عدد الأحرف 15 على الأقل.", "بضع كلمات لا علاقة بينها تشكل كلمة مرور طويلة يسهل تذكرها."},
			want:      "عدد الأحرف 15 على الأقل. بضع كلمات لا علاقة بينها تشكل كلمة مرور طويلة يسهل تذكرها.",
		},
		{
			name:      "Korean joins with a space",
			ctx:       ctxFor("ko"),
			sentences: []string{"15자 이상이어야 합니다.", "서로 관련 없는 단어 몇 개를 조합하면 기억하기 쉬운 긴 비밀번호가 됩니다."},
			want:      "15자 이상이어야 합니다. 서로 관련 없는 단어 몇 개를 조합하면 기억하기 쉬운 긴 비밀번호가 됩니다.",
		},
		{
			name:      "Swahili joins with a space",
			ctx:       ctxFor("sw"),
			sentences: []string{"Angalau herufi 15.", "Maneno machache yasiyohusiana huunda nenosiri refu ambalo ni rahisi kukumbuka."},
			want:      "Angalau herufi 15. Maneno machache yasiyohusiana huunda nenosiri refu ambalo ni rahisi kukumbuka.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, JoinSentences(tc.ctx, tc.sentences...))
		})
	}
}

func TestJoinSentences_SkipsEmptySentences(t *testing.T) {
	en := ctxFor("en")
	ja := ctxFor("ja")

	assert.Empty(t, JoinSentences(en))
	assert.Empty(t, JoinSentences(en, "", ""))
	assert.Equal(t, "Only.", JoinSentences(en, "", "Only.", ""))
	assert.Equal(t, "First. Third.", JoinSentences(en, "First.", "", "Third."))
	assert.Equal(t, "First. Second.", JoinSentences(en, "", "First.", "", "Second.", ""))
	assert.Equal(t, "一つ目。三つ目。", JoinSentences(ja, "一つ目。", "", "三つ目。"))
}
