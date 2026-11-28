package executor

import _ "embed"

// Keep the configuration and executable in the same frozen release. Migration
// will supply access.conf separately; printing this template never starts a
// listener, changes the website configuration, or exposes an entry secret.
//
//go:embed panel_gateway.conf
var panelGatewayMain string

func PanelGatewayMainConfiguration() string { return panelGatewayMain }
