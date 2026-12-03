package legaldocuments

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	mustAccept     = record.LegalDocumentKindMustAccept
	forInformation = record.LegalDocumentKindForInformation
)

// mustAcceptDocuments answers seven documents and the current version of each candidate in
// candidateIDs, the version ids numbered by document and version (12 is document 1's version 2):
//
//	1 must accept, all apps, current version 12
//	2 must accept, selected apps listing client 7, version 21
//	3 for information, all apps, version 31
//	4 must accept, selected apps listing client 8 alone, version 41
//	5 must accept, all apps, retired, version 51
//	6 must accept, all apps, never published
//	7 must accept, all apps, version 71
func mustAcceptDocuments(database *datamocks.Database, candidateIDs []int64) {
	database.EXPECT().GetAllLegalDocuments(mock.Anything, (*sql.Tx)(nil)).Return([]record.LegalDocument{
		{ID: 1, ShortName: "terms", Kind: mustAccept, AppliesToAllApps: true},
		{ID: 2, ShortName: "shop-terms", Kind: mustAccept},
		{ID: 3, ShortName: "privacy", Kind: forInformation, AppliesToAllApps: true},
		{ID: 4, ShortName: "other-shop-terms", Kind: mustAccept},
		{ID: 5, ShortName: "retired", Kind: mustAccept, AppliesToAllApps: true, RetiredAt: sql.NullTime{Time: published, Valid: true}},
		{ID: 6, ShortName: "unpublished", Kind: mustAccept, AppliesToAllApps: true},
		{ID: 7, ShortName: "house-rules", Kind: mustAccept, AppliesToAllApps: true},
	}, nil).Once()
	current := map[int64]record.LegalDocumentVersion{
		1: {ID: 12, LegalDocumentID: 1, VersionNumber: 2, Title: "Terms v2"},
		2: {ID: 21, LegalDocumentID: 2, VersionNumber: 1, Title: "Shop terms"},
		3: {ID: 31, LegalDocumentID: 3, VersionNumber: 1, Title: "Privacy"},
		4: {ID: 41, LegalDocumentID: 4, VersionNumber: 1, Title: "Other shop terms"},
		5: {ID: 51, LegalDocumentID: 5, VersionNumber: 1, Title: "Retired"},
		7: {ID: 71, LegalDocumentID: 7, VersionNumber: 1, Title: "House rules"},
	}
	var answered []record.LegalDocumentVersion
	for _, id := range candidateIDs {
		if v, ok := current[id]; ok {
			answered = append(answered, v)
		}
	}
	database.EXPECT().GetCurrentLegalDocumentVersionsByLegalDocumentIDs(mock.Anything, (*sql.Tx)(nil), candidateIDs).
		Return(answered, nil).Once()
	database.EXPECT().GetLegalDocumentClientsByClientID(mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return([]record.LegalDocumentClient{{LegalDocumentID: 2, ClientID: 7}}, nil).Maybe()
}

// acceptedVersions makes the user 42 hold acceptances of the versions given.
func acceptedVersions(database *datamocks.Database, versionIDs ...int64) {
	acceptances := []record.LegalDocumentAcceptance{}
	for _, id := range versionIDs {
		acceptances = append(acceptances, record.LegalDocumentAcceptance{UserID: 42, LegalDocumentVersionID: id})
	}
	database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).Return(acceptances, nil)
}

// owedVersions answers each owed document's short name and the id of the version owed.
func owedVersions(owed []InEffect) map[string]int64 {
	out := map[string]int64{}
	for _, d := range owed {
		out[d.Document.ShortName] = d.Current.ID
	}
	return out
}

var shop = &record.Client{ID: 7, ClientIdentifier: "shop"}

func TestOwed_TheMustAcceptDocumentsForTheAppWhoseCurrentVersionTheUserHasNotAccepted(t *testing.T) {
	database := datamocks.NewDatabase(t)
	mustAcceptDocuments(database, []int64{1, 2, 3, 6, 7})
	// Version 1 of the terms, the shop's terms and the privacy notice's only version: the terms'
	// version 2 and the house rules are still owed.
	acceptedVersions(database, 11, 21, 31)

	owed, err := NewReader(database).Owed(context.Background(), shop, 42)
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{"terms": 12, "house-rules": 71}, owedVersions(owed),
		"the current version of each must-accept document for all apps or for the shop, not yet accepted")
	assert.Equal(t, "terms", owed[0].Document.ShortName, "in id order")
}

func TestOwed_EveryCurrentVersionAcceptedOwesNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	mustAcceptDocuments(database, []int64{1, 2, 3, 6, 7})
	acceptedVersions(database, 12, 21, 71)

	owed, err := NewReader(database).Owed(context.Background(), shop, 42)
	require.NoError(t, err)
	assert.Empty(t, owed)
}

func TestOwed_AnotherAppsDocumentIsNotOwed(t *testing.T) {
	database := datamocks.NewDatabase(t)
	mustAcceptDocuments(database, []int64{1, 3, 6, 7})
	database.EXPECT().GetLegalDocumentClientsByClientID(mock.Anything, (*sql.Tx)(nil), int64(9)).
		Return([]record.LegalDocumentClient{}, nil)
	acceptedVersions(database)

	owed, err := NewReader(database).Owed(context.Background(), &record.Client{ID: 9, ClientIdentifier: "blog"}, 42)
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{"terms": 12, "house-rules": 71}, owedVersions(owed),
		"the all-apps documents alone: the shop's terms and client 8's are not the blog's")
}

func TestOwed_TheAdminConsolesOwnClientOwesNothingAndReadsNothing(t *testing.T) {
	// Strict mocks with no expectation: any read fails the test.
	database := datamocks.NewDatabase(t)

	owed, err := NewReader(database).Owed(context.Background(),
		&record.Client{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier}, 42)
	require.NoError(t, err)
	assert.Empty(t, owed)
}

func TestOwed_NoMustAcceptDocumentInEffectReadsNoAcceptance(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.EXPECT().GetAllLegalDocuments(mock.Anything, (*sql.Tx)(nil)).Return([]record.LegalDocument{
		{ID: 3, ShortName: "privacy", Kind: forInformation, AppliesToAllApps: true},
	}, nil).Once()
	database.EXPECT().GetCurrentLegalDocumentVersionsByLegalDocumentIDs(mock.Anything, (*sql.Tx)(nil), []int64{3}).
		Return([]record.LegalDocumentVersion{{ID: 31, LegalDocumentID: 3, VersionNumber: 1}}, nil).Once()
	database.EXPECT().GetLegalDocumentClientsByClientID(mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return([]record.LegalDocumentClient{}, nil)

	owed, err := NewReader(database).Owed(context.Background(), shop, 42)
	require.NoError(t, err)
	assert.Empty(t, owed, "a notice for information is never accepted")
}

func TestOwed_AFailedReadIsAnError(t *testing.T) {
	failure := errors.New("database down")

	database := datamocks.NewDatabase(t)
	database.EXPECT().GetLegalDocumentClientsByClientID(mock.Anything, (*sql.Tx)(nil), int64(7)).Return(nil, failure)
	_, err := NewReader(database).Owed(context.Background(), shop, 42)
	require.ErrorIs(t, err, failure)

	database = datamocks.NewDatabase(t)
	mustAcceptDocuments(database, []int64{1, 2, 3, 6, 7})
	database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).Return(nil, failure)
	_, err = NewReader(database).Owed(context.Background(), shop, 42)
	require.ErrorIs(t, err, failure, "never read as nothing accepted, nor as everything")

	// A document whose versions can't be read is never skipped: skipping it would leave a must-accept
	// document unowed, and its users signing in without it.
	database = datamocks.NewDatabase(t)
	database.EXPECT().GetLegalDocumentClientsByClientID(mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return([]record.LegalDocumentClient{}, nil)
	database.EXPECT().GetAllLegalDocuments(mock.Anything, (*sql.Tx)(nil)).Return([]record.LegalDocument{
		{ID: 1, ShortName: "terms", Kind: mustAccept, AppliesToAllApps: true},
	}, nil).Once()
	database.EXPECT().GetCurrentLegalDocumentVersionsByLegalDocumentIDs(mock.Anything, (*sql.Tx)(nil), []int64{1}).
		Return(nil, failure).Once()
	owed, err := NewReader(database).Owed(context.Background(), shop, 42)
	require.ErrorIs(t, err, failure, "a document whose versions can't be read is not skipped")
	assert.Nil(t, owed)
}
