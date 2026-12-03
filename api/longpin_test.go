package api_test

import (
	"testing"

	"github.com/hostryhq/svc-identity/double"
	"github.com/hostryhq/svc-identity/internal/gen"
	"github.com/hostryhq/svc-identity/service"
)

// P2-M8: a money-moving allowance permission (catalogue flag long_pin) forces a 6-digit PIN, and granting one to a
// member whose PIN is not known to be 6 digits withdraws that PIN until a reset.
func TestLongPinPermissionsForceSixDigitPins(t *testing.T) {
	e := newEnv(t)
	owner, _ := e.ownerSession()
	tok := owner.Tokens.AccessToken
	sd := e.d.Service.Seed()
	plainRole, allowRole := newID(), newID()
	_ = sd.Role(e.ctx, org.String(), plainRole, "Waiter", []string{"member.read"})
	_ = sd.Role(e.ctx, org.String(), allowRole, "Cashier", []string{"bill.rebill"})
	mk := func(name, mobile, roleID string) string {
		id := newID()
		_ = sd.Member(e.ctx, org.String(), service.SeedMember{ID: id, Name: name, Mobile: mobile,
			Assignments: []service.SeedAssignment{{ID: newID(), RoleID: roleID, Outlets: []string{outletA}}}})
		return id
	}
	dev := double.NewDevice(newID())
	e.activate(tok, gen.Pos, dev)
	var dtok gen.DeviceToken
	e.mustJSON(200, "POST", "/v1/tokens/device", "", gen.DeviceGrant{GrantType: gen.DeviceGrantGrantTypeDevice, DeviceId: dev.ID, Assertion: dev.Assert(e.d.Clock.Now(), e.jti(), service.AssertionClaims{})}, &dtok)
	setPin := func(member, pin string) int {
		var a gen.PinResetAuthorisation
		e.mustJSON(201, "POST", "/v1/members/"+member+"/pin-reset-authorisations", tok, nil, &a)
		c, _, _ := e.do("PUT", "/v1/members/"+member+"/pin", dtok.AccessToken, gen.SetPin{DeviceId: dev.ID, Pin: pin, PinResetAuthorisationId: &a.Id})
		return c
	}
	packHasVerifier := func(member string) bool {
		var pack gen.OfflinePack
		e.mustJSON(200, "GET", "/v1/devices/"+dev.ID+"/offline-packs/latest", dtok.AccessToken, nil, &pack)
		for _, m := range packClaims(pack).Members {
			if m.MemberId == member {
				return m.PinVerifier != nil
			}
		}
		t.Fatalf("member %s not in pack", member)
		return false
	}

	// A holder of an allowance permission cannot set a 4-digit PIN; 6 digits work. A plain waiter may use 4.
	allow := mk("Asha", "+919111110001", allowRole)
	if c := setPin(allow, "4829"); c != 422 {
		t.Fatalf("4-digit PIN for a bill.rebill holder: %d, want 422", c)
	}
	if c := setPin(allow, "482916"); c != 200 {
		t.Fatalf("6-digit PIN: %d", c)
	}
	plain := mk("Ravi", "+919111110002", plainRole)
	if c := setPin(plain, "4829"); c != 200 {
		t.Fatalf("4-digit PIN for a plain waiter: %d", c)
	}
	long := mk("Meena", "+919111110003", plainRole)
	if c := setPin(long, "482916"); c != 200 {
		t.Fatalf("6-digit PIN: %d", c)
	}
	if !packHasVerifier(plain) || !packHasVerifier(long) {
		t.Fatal("PINs must be in the pack before the role change")
	}

	// Adding the allowance permission to the waiter role withdraws the 4-digit PIN of its holders only.
	var r gen.Role
	e.mustJSON(200, "PUT", "/v1/roles/"+plainRole, tok, gen.RoleInput{Name: "Waiter", Permissions: []string{"member.read", "order.line.cancel.grace"}}, &r)
	if packHasVerifier(plain) {
		t.Fatal("a 4-digit PIN stayed valid after the role gained a long_pin permission")
	}
	if !packHasVerifier(long) {
		t.Fatal("a 6-digit PIN was withdrawn although it already meets the rule")
	}
	if c := setPin(plain, "4829"); c != 422 {
		t.Fatalf("4-digit reset after the change: %d, want 422", c)
	}
	if c := setPin(plain, "482917"); c != 200 || !packHasVerifier(plain) {
		t.Fatalf("6-digit reset: %d", c)
	}

	// Assigning a second role that carries the permission does the same.
	other := mk("Kiran", "+919111110004", plainRole)
	e.mustJSON(200, "PUT", "/v1/roles/"+plainRole, tok, gen.RoleInput{Name: "Waiter", Permissions: []string{"member.read"}}, &r)
	if c := setPin(other, "4829"); c != 200 {
		t.Fatalf("4-digit PIN: %d", c)
	}
	var ra gen.RoleAssignment
	e.mustJSON(201, "POST", "/v1/members/"+other+"/role-assignments", tok, gen.AssignmentInput{Id: newID(), RoleId: allowRole, OutletIds: &[]string{outletA}}, &ra)
	if packHasVerifier(other) {
		t.Fatal("a 4-digit PIN stayed valid after a long_pin role was assigned")
	}
}
