package render

import (
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
)

func TestShorten_CutsPastTheBoundWithAnEllipsis(t *testing.T) {
	assert.Equal(t, "Order management API", Shorten("  Order management API ", 50), "a short text is kept whole")
	assert.Equal(t, strings.Repeat("a", 50), Shorten(strings.Repeat("a", 50), 50), "a text at the bound is kept whole")
	assert.Equal(t, strings.Repeat("a", 49)+"…", Shorten(strings.Repeat("a", 51), 50))
	assert.Equal(t, "Internal reporting, dashboards and scheduled…",
		Shorten("Internal reporting, dashboards and scheduled exports", 46), "no space is left before the ellipsis")
	assert.Equal(t, "Relatórios internos, painéis e exportações agend…",
		Shorten("Relatórios internos, painéis e exportações agendadas", 49), "characters are counted, not bytes")
	assert.Equal(t, "North South East West",
		Shorten("North\nSouth\r\nEast\rWest", 50), "LF, CRLF and lone CR convert to single spaces")
	assert.Equal(t, "Alpha Beta Gamma",
		Shorten("  Alpha\n\nBeta \r\n\t Gamma  ", 50), "blank lines and spaces around breaks collapse to one space")
	assert.Equal(t, "North region orders South region orders East…",
		Shorten("North region orders\nSouth region orders\r\nEast\rWest region orders", 46),
		"line breaks convert to spaces before shortening and leave no trailing space before the ellipsis")
	assert.Equal(t, "Alpha Beta",
		Shorten("Alpha"+strings.Repeat("\n", 60)+"Beta", 50),
		"many blank lines collapse before counting toward the length limit")
	assert.Empty(t, Shorten(" \r\n\t\r ", 50), "whitespace and line breaks alone shorten to empty")
}

func TestResourceChoices_LabelEachWithItsShortenedDescription(t *testing.T) {
	const multiline = "North region orders\nSouth region orders\r\nEast region orders\rWest region orders"
	choices := ResourceChoices([]api.ResourceResponse{
		{ID: 1, ResourceIdentifier: "orders-api", Description: "Order management API"},
		{ID: 2, ResourceIdentifier: "reporting", Description: "Internal reporting, dashboards and scheduled exports for finance"},
		{ID: 3, ResourceIdentifier: "bare"},
		{ID: 4, ResourceIdentifier: "regional", Description: multiline},
	})

	assert.Equal(t, []Choice{
		{ID: 1, Identifier: "orders-api", Label: "orders-api – Order management API", Description: "Order management API"},
		{ID: 2, Identifier: "reporting", Label: "reporting – Internal reporting, dashboards and scheduled expo…",
			Description: "Internal reporting, dashboards and scheduled exports for finance"},
		{ID: 3, Identifier: "bare", Label: "bare"},
		{ID: 4, Identifier: "regional", Label: "regional – North region orders South region orders East regi…", Description: multiline},
	}, choices)
}

func TestGroupChoices_LabelEachWithItsShortenedDescription(t *testing.T) {
	const multiline = "Finance\n\nAccounts\r\nPayroll\rAudit"
	choices := GroupChoices([]api.GroupResponse{
		{ID: 4, GroupIdentifier: "finance", Description: " Finance team "},
		{ID: 5, GroupIdentifier: "bare"},
		{ID: 6, GroupIdentifier: "ledger", Description: multiline},
	})

	assert.Equal(t, []Choice{
		{ID: 4, Identifier: "finance", Label: "finance – Finance team", Description: "Finance team"},
		{ID: 5, Identifier: "bare", Label: "bare"},
		{ID: 6, Identifier: "ledger", Label: "ledger – Finance Accounts Payroll Audit", Description: multiline},
	}, choices)
}

func TestLookupGroupChoices_FlattenLabelAndKeepMultilineDescription(t *testing.T) {
	const multiline = "Warehouse\r\nNorth dock\rSouth dock\nOverflow"
	choices := LookupGroupChoices([]api.LookupGroupResponse{
		{ID: 7, GroupIdentifier: "warehouse", Description: multiline},
		{ID: 8, GroupIdentifier: "bare", Description: " \n\r\n "},
	})

	assert.Equal(t, []Choice{
		{ID: 7, Identifier: "warehouse", Label: "warehouse – Warehouse North dock South dock Overflow", Description: multiline},
		{ID: 8, Identifier: "bare", Label: "bare"},
	}, choices)
}

func TestPermissionChoices_NameEachByItsPermissionIdentifier(t *testing.T) {
	const multiline = "Export\n\nCSV\r\nJSON\rPDF"
	choices := PermissionChoices([]api.ResourcePermissionResponse{
		{PermissionResponse: api.PermissionResponse{ID: 6, PermissionIdentifier: "read", Description: "Read orders", Resource: api.ResourceResponse{ResourceIdentifier: "orders-api"}}},
		{PermissionResponse: api.PermissionResponse{ID: 7, PermissionIdentifier: "write"}},
		{PermissionResponse: api.PermissionResponse{ID: 8, PermissionIdentifier: "export", Description: multiline}},
	})

	assert.Equal(t, []Choice{
		{ID: 6, Identifier: "read", Label: "read – Read orders", Description: "Read orders"},
		{ID: 7, Identifier: "write", Label: "write"},
		{ID: 8, Identifier: "export", Label: "export – Export CSV JSON PDF", Description: multiline},
	}, choices)
}

func TestRoleChoices_LabelEachWithItsShortenedDescription(t *testing.T) {
	const multiline = "Review\r\nApprove\rPublish\nArchive"
	choices := RoleChoices([]api.RoleResponse{
		{ID: 1, RoleIdentifier: "authserver-administrator", Description: "Holds authserver:manage"},
		{ID: 3, RoleIdentifier: "authserver-user-administrator", Description: "Holds authserver:manage-users"},
		{ID: 8, RoleIdentifier: "order-managers", Description: " Manage customer orders "},
		{ID: 9, RoleIdentifier: "bare"},
		{ID: 10, RoleIdentifier: "billing-auditor", Description: "Holds internal reporting, dashboards and scheduled exports for finance"},
		{ID: 11, RoleIdentifier: "editors", Description: multiline},
	})

	assert.Equal(t, []Choice{
		{ID: 1, Identifier: "authserver-administrator", Label: "authserver-administrator – Holds authserver:manage", Description: "Holds authserver:manage"},
		{ID: 3, Identifier: "authserver-user-administrator", Label: "authserver-user-administrator – Holds authserver:manage-users", Description: "Holds authserver:manage-users"},
		{ID: 8, Identifier: "order-managers", Label: "order-managers – Manage customer orders", Description: "Manage customer orders"},
		{ID: 9, Identifier: "bare", Label: "bare"},
		{ID: 10, Identifier: "billing-auditor", Label: "billing-auditor – Holds internal reporting, dashboards and schedule…", Description: "Holds internal reporting, dashboards and scheduled exports for finance"},
		{ID: 11, Identifier: "editors", Label: "editors – Review Approve Publish Archive", Description: multiline},
	}, choices)
}

func TestLookupResourceChoices_LabelEachWithItsShortenedDescription(t *testing.T) {
	const multiline = "Orders API\r\nBilling\rShipping\nReturns"
	choices := LookupResourceChoices([]api.LookupResourceResponse{
		{ID: 1, ResourceIdentifier: "orders-api", Description: " Order management API "},
		{ID: 2, ResourceIdentifier: "bare"},
		{ID: 3, ResourceIdentifier: "fulfilment", Description: multiline},
	})

	assert.Equal(t, []Choice{
		{ID: 1, Identifier: "orders-api", Label: "orders-api – Order management API", Description: "Order management API"},
		{ID: 2, Identifier: "bare", Label: "bare"},
		{ID: 3, Identifier: "fulfilment", Label: "fulfilment – Orders API Billing Shipping Returns", Description: multiline},
	}, choices)
}
