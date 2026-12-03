package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A legal document's Applies to (#622) on every engine: all apps or the apps it lists, the list
// keyed once per pair, and each link removed with either side, leaving the other.

func linkDocumentToClient(t *testing.T, documentID, clientID int64) *record.LegalDocumentClient {
	t.Helper()
	link := &record.LegalDocumentClient{LegalDocumentID: documentID, ClientID: clientID}
	require.NoError(t, database.CreateLegalDocumentClient(context.Background(), nil, link))
	return link
}

// linkedClientIDs answers the client ids a document lists, in the order they were read.
func linkedClientIDs(t *testing.T, documentID int64) []int64 {
	t.Helper()
	links, err := database.GetLegalDocumentClientsByLegalDocumentID(context.Background(), nil, documentID)
	require.NoError(t, err)
	ids := []int64{}
	for _, link := range links {
		assert.Equal(t, documentID, link.LegalDocumentID)
		ids = append(ids, link.ClientID)
	}
	return ids
}

// linkedDocumentIDs answers the document ids that list a client, in the order they were read.
func linkedDocumentIDs(t *testing.T, clientID int64) []int64 {
	t.Helper()
	links, err := database.GetLegalDocumentClientsByClientID(context.Background(), nil, clientID)
	require.NoError(t, err)
	ids := []int64{}
	for _, link := range links {
		assert.Equal(t, clientID, link.ClientID)
		ids = append(ids, link.LegalDocumentID)
	}
	return ids
}

func TestLegalDocument_AppliesToIsStoredAndReadBack(t *testing.T) {
	ctx := context.Background()

	all := newLegalDocument(record.LegalDocumentKindMustAccept)
	all.AppliesToAllApps = true
	require.NoError(t, database.CreateLegalDocument(ctx, nil, all))
	selected := newLegalDocument(record.LegalDocumentKindMustAccept)
	selected.AppliesToAllApps = false
	require.NoError(t, database.CreateLegalDocument(ctx, nil, selected))

	got, err := database.GetLegalDocumentByID(ctx, nil, all.ID)
	require.NoError(t, err)
	assert.True(t, got.AppliesToAllApps, "a document created for all apps reads back so")
	assert.Equal(t, "all_apps", got.AppliesTo())
	got, err = database.GetLegalDocumentByID(ctx, nil, selected.ID)
	require.NoError(t, err)
	assert.False(t, got.AppliesToAllApps, "a document created for selected apps reads back so")
	assert.Equal(t, "selected_apps", got.AppliesTo())

	byName, err := database.GetLegalDocumentByShortName(ctx, nil, selected.ShortName)
	require.NoError(t, err)
	assert.False(t, byName.AppliesToAllApps, "the short name lookup reads it too")
	docs, err := database.GetAllLegalDocuments(ctx, nil)
	require.NoError(t, err)
	seen := map[int64]bool{}
	for _, doc := range docs {
		seen[doc.ID] = doc.AppliesToAllApps
	}
	assert.True(t, seen[all.ID], "the list reads it")
	assert.Contains(t, seen, selected.ID)
	assert.False(t, seen[selected.ID], "the list reads it")
}

func TestLegalDocument_AppliesToHasItsOwnWriter(t *testing.T) {
	ctx := context.Background()
	doc := newLegalDocument(record.LegalDocumentKindMustAccept)
	doc.AppliesToAllApps = true
	require.NoError(t, database.CreateLegalDocument(ctx, nil, doc))
	stored, err := database.GetLegalDocumentByID(ctx, nil, doc.ID)
	require.NoError(t, err)

	time.Sleep(timestampTick)
	require.NoError(t, database.UpdateLegalDocumentAppliesToAllApps(ctx, nil, doc.ID, false))
	got, err := database.GetLegalDocumentByID(ctx, nil, doc.ID)
	require.NoError(t, err)
	assert.False(t, got.AppliesToAllApps, "the writer sets selected apps")
	assert.Equal(t, doc.ShortName, got.ShortName, "and changes nothing else")
	assert.Equal(t, doc.DraftTitle, got.DraftTitle, "and changes nothing else")
	assert.True(t, got.UpdatedAt.Time.After(stored.UpdatedAt.Time), "updated_at moves")

	// A draft saved from the read taken before the change writes the whole row from it, and must
	// not put all apps back: Applies to is not part of the whole-row UPDATE.
	stored.DraftTitle = sql.NullString{String: "Terms of use, revised", Valid: true}
	require.NoError(t, database.UpdateLegalDocument(ctx, nil, stored))
	got, err = database.GetLegalDocumentByID(ctx, nil, doc.ID)
	require.NoError(t, err)
	assert.Equal(t, "Terms of use, revised", got.DraftTitle.String, "the draft is saved")
	assert.False(t, got.AppliesToAllApps, "a whole-row update leaves Applies to as it was")

	require.NoError(t, database.UpdateLegalDocumentAppliesToAllApps(ctx, nil, doc.ID, true))
	got, err = database.GetLegalDocumentByID(ctx, nil, doc.ID)
	require.NoError(t, err)
	assert.True(t, got.AppliesToAllApps, "the writer sets all apps back")
}

func TestLegalDocumentClient_ListsAndReadsFromBothSides(t *testing.T) {
	ctx := context.Background()
	doc := createLegalDocument(t, record.LegalDocumentKindMustAccept)
	other := createLegalDocument(t, record.LegalDocumentKindForInformation)
	first := createTestClient(t)
	second := createTestClient(t)

	link := linkDocumentToClient(t, doc.ID, first.ID)
	assert.NotZero(t, link.ID)
	assert.True(t, link.CreatedAt.Valid, "created_at is stamped")
	linkDocumentToClient(t, doc.ID, second.ID)
	linkDocumentToClient(t, other.ID, first.ID)

	assert.Equal(t, []int64{first.ID, second.ID}, linkedClientIDs(t, doc.ID), "a document's apps, in id order")
	assert.Equal(t, []int64{first.ID}, linkedClientIDs(t, other.ID))
	assert.Equal(t, []int64{doc.ID, other.ID}, linkedDocumentIDs(t, first.ID), "a client's documents, in id order")
	assert.Equal(t, []int64{doc.ID}, linkedDocumentIDs(t, second.ID))

	none := createLegalDocument(t, record.LegalDocumentKindMustAccept)
	assert.Equal(t, []int64{}, linkedClientIDs(t, none.ID), "a document listing nothing reads no row")

	require.NoError(t, database.DeleteLegalDocumentClient(ctx, nil, link.ID))
	assert.Equal(t, []int64{second.ID}, linkedClientIDs(t, doc.ID), "deleting a link removes that one")
	assert.Equal(t, []int64{other.ID}, linkedDocumentIDs(t, first.ID))
}

// GetLegalDocumentClientsByLegalDocumentIDs answers whole app rows for each named document, each
// document's in the order they were added (#747 decision 1): nothing for a document listing no
// apps, an unknown id or an unasked document, deduplication of repeated ids, and nothing with no
// statement for an empty list.
func TestLegalDocumentClient_ListsAppsByDocumentIDs(t *testing.T) {
	ctx := context.Background()
	doc := createLegalDocument(t, record.LegalDocumentKindMustAccept)
	other := createLegalDocument(t, record.LegalDocumentKindForInformation)
	none := createLegalDocument(t, record.LegalDocumentKindMustAccept)
	unasked := createLegalDocument(t, record.LegalDocumentKindMustAccept)

	first := createTestClient(t)
	second := createTestClient(t)
	third := createTestClient(t)

	// Link clients to doc in non-ascending client_id order (third, first, second) so added order
	// (link id order) differs from the unique (legal_document_id, client_id) index order.
	docLink1 := linkDocumentToClient(t, doc.ID, third.ID)
	docLink2 := linkDocumentToClient(t, doc.ID, first.ID)
	docLink3 := linkDocumentToClient(t, doc.ID, second.ID)
	otherLink1 := linkDocumentToClient(t, other.ID, second.ID)
	otherLink2 := linkDocumentToClient(t, other.ID, first.ID)
	linkDocumentToClient(t, unasked.ID, first.ID)

	got, err := database.GetLegalDocumentClientsByLegalDocumentIDs(ctx, nil,
		[]int64{doc.ID, other.ID, none.ID, doc.ID + 1_000_000, doc.ID})
	require.NoError(t, err)
	require.Len(t, got, 5, "only the named documents' links, each once")

	byDoc := map[int64][]record.LegalDocumentClient{}
	for _, link := range got {
		byDoc[link.LegalDocumentID] = append(byDoc[link.LegalDocumentID], link)
	}

	assertWholeRows := func(want []*record.LegalDocumentClient, gotRows []record.LegalDocumentClient, label string) {
		t.Helper()
		require.Lenf(t, gotRows, len(want), "%s row count", label)
		for i, w := range want {
			g := gotRows[i]
			assert.Equalf(t, w.ID, g.ID, "%s[%d] id", label, i)
			assert.Equalf(t, w.LegalDocumentID, g.LegalDocumentID, "%s[%d] legal_document_id", label, i)
			assert.Equalf(t, w.ClientID, g.ClientID, "%s[%d] client_id", label, i)
			assert.Truef(t, g.CreatedAt.Valid, "%s[%d] created_at is read", label, i)
			assert.WithinDurationf(t, w.CreatedAt.Time, g.CreatedAt.Time, time.Microsecond,
				"%s[%d] created_at reads back: wrote %v, read %v", label, i, w.CreatedAt.Time, g.CreatedAt.Time)
		}
	}

	assertWholeRows([]*record.LegalDocumentClient{docLink1, docLink2, docLink3}, byDoc[doc.ID], "doc")
	assertWholeRows([]*record.LegalDocumentClient{otherLink1, otherLink2}, byDoc[other.ID], "other")
	assert.Empty(t, byDoc[none.ID], "a document listing no apps has no rows")
	assert.Empty(t, byDoc[unasked.ID], "an unasked document's apps are not returned")

	// An empty list returns nothing and issues no statement: a cancelled context would fail if any
	// statement reached the driver.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	empty, err := database.GetLegalDocumentClientsByLegalDocumentIDs(cancelledCtx, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, empty)
	empty, err = database.GetLegalDocumentClientsByLegalDocumentIDs(cancelledCtx, nil, []int64{})
	require.NoError(t, err)
	assert.Empty(t, empty)
}

func TestLegalDocumentClient_ADocumentListsAnAppOnce(t *testing.T) {
	ctx := context.Background()
	doc := createLegalDocument(t, record.LegalDocumentKindMustAccept)
	client := createTestClient(t)
	linkDocumentToClient(t, doc.ID, client.ID)

	err := database.CreateLegalDocumentClient(ctx, nil, &record.LegalDocumentClient{LegalDocumentID: doc.ID, ClientID: client.ID})
	require.ErrorIs(t, err, data.ErrUniqueViolation, "a second row for the pair is refused")
	assert.Equal(t, []int64{client.ID}, linkedClientIDs(t, doc.ID))

	require.Error(t, database.CreateLegalDocumentClient(ctx, nil, &record.LegalDocumentClient{LegalDocumentID: doc.ID}),
		"a link names a client")
	require.Error(t, database.CreateLegalDocumentClient(ctx, nil, &record.LegalDocumentClient{ClientID: client.ID}),
		"a link names a document")
}

// Deleting an app leaves its documents on their other apps; a document left with no apps applies
// to nobody and is still set to selected apps, never silently to all apps.
func TestLegalDocumentClient_DeletingAClientLeavesTheDocumentOnItsOtherApps(t *testing.T) {
	ctx := context.Background()
	doc := newLegalDocument(record.LegalDocumentKindMustAccept)
	doc.AppliesToAllApps = false
	require.NoError(t, database.CreateLegalDocument(ctx, nil, doc))
	only := newLegalDocument(record.LegalDocumentKindMustAccept)
	only.AppliesToAllApps = false
	require.NoError(t, database.CreateLegalDocument(ctx, nil, only))
	deleted := createTestClient(t)
	kept := createTestClient(t)
	linkDocumentToClient(t, doc.ID, deleted.ID)
	linkDocumentToClient(t, doc.ID, kept.ID)
	linkDocumentToClient(t, only.ID, deleted.ID)

	require.NoError(t, database.DeleteClient(ctx, nil, deleted.ID))

	assert.Equal(t, []int64{kept.ID}, linkedClientIDs(t, doc.ID), "the document keeps its other app")
	assert.Equal(t, []int64{}, linkedClientIDs(t, only.ID), "the document whose one app was deleted lists none")
	assert.Equal(t, []int64{}, linkedDocumentIDs(t, deleted.ID))
	for _, id := range []int64{doc.ID, only.ID} {
		got, err := database.GetLegalDocumentByID(ctx, nil, id)
		require.NoError(t, err)
		require.NotNil(t, got, "deleting a client deletes no document")
		assert.False(t, got.AppliesToAllApps, "and leaves it on selected apps")
	}
}

func TestLegalDocumentClient_DeletingADocumentRemovesItsLinksAndKeepsTheClients(t *testing.T) {
	ctx := context.Background()
	doc := createLegalDocument(t, record.LegalDocumentKindMustAccept)
	other := createLegalDocument(t, record.LegalDocumentKindMustAccept)
	client := createTestClient(t)
	linkDocumentToClient(t, doc.ID, client.ID)
	linkDocumentToClient(t, other.ID, client.ID)

	require.NoError(t, database.DeleteLegalDocument(ctx, nil, doc.ID), "a never-published document is deleted with its apps")

	assert.Equal(t, []int64{other.ID}, linkedDocumentIDs(t, client.ID), "the deleted document's link went with it")
	survivor, err := database.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	assert.NotNil(t, survivor, "deleting a document deletes no client")
}
