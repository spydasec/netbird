//go:build !android && !ios && !freebsd && !js

package main

import (
	"github.com/netbirdio/netbird/client/ui/services"
)

const notifyIDBirdDrop = "netbird-birddrop-"

// onBirdDropOffer opens the accept window for a new offer, or only notifies
// when the user chose notifications in the Bird Drop settings.
func (t *Tray) onBirdDropOffer(o services.BirdDropOffer) {
	if t.svc.WindowManager != nil && !t.svc.Preferences.Get().BirdDrop.NotifyOnly {
		t.svc.WindowManager.OpenBirdDropOffer(o.ID)
		return
	}
	if !t.isNotificationsEnabled() {
		return
	}
	body := t.loc.T("notify.birdDrop.offer.body", "peer", o.From, "name", o.Name)
	if o.Kind == services.BirdDropKindClipboard {
		body = t.loc.T("notify.birdDrop.offer.clipboardBody", "peer", o.From)
	}
	t.notify(t.loc.T("notify.birdDrop.offer.title"), body, notifyIDBirdDrop+o.ID)
}
