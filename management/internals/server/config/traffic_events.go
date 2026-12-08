package config

type TrafficEventsConfig struct {
	// URL is the public address peers send traffic events to, such as
	// https://netbird.example.com:443. The combined server sets it from its exposed
	// address; empty means peers are not told to send events.
	URL string
}
