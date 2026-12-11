package batch

// ConfigureHeldKeyring records the gateway's held keyring during startup.
// It performs no key operations and starts no work. The next storage piece
// will put it behind permittedKeys and the holder-mark permissions before
// using it in managed or Pool paths, and finish configuration before starting
// those paths. Today's paths do not read this field.
func (s *Service) ConfigureHeldKeyring(keyring HeldKeyring) {
	s.heldKeyring = keyring
}
