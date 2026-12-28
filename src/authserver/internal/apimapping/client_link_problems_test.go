package apimapping

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClientLinkProblems(t *testing.T) {
	assert.Empty(t, clientLinkProblems(context.Background(), clientWebsiteLinkRule, ""))
	assert.Empty(t, clientLinkProblems(context.Background(), clientWebsiteLinkRule, "https://app.example/legal#privacy"))

	problems := clientLinkProblems(context.Background(), clientWebsiteLinkRule, "https://app.example/legal[1]")
	if assert.Len(t, problems, 1) {
		assert.Equal(t, "invalid_syntax", problems[0].Rule)
		assert.Equal(t, "Invalid website URL.", problems[0].Message)
	}
}
