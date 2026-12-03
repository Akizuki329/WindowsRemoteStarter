package le

import (
	"crypto"
	"crypto/ecdsa"

	"github.com/go-acme/lego/v4/registration"
)

// acmeUser ACME 账户。
type acmeUser struct {
	Email        string
	Registration *registration.Resource
	key          *ecdsa.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.Email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.Registration }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }
