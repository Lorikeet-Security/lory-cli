package webscan

import (
	"context"

	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

var newDefaultClient = func() *client.LoryClient {
	return client.NewLoryClient(client.DefaultBaseURL, "")
}

// ScanTargetURL performs web security checks via the Lorikeet platform scan-api endpoint
func ScanTargetURL(rawURL string) (*types.WebScanResult, error) {
	return newDefaultClient().ScanWebTarget(context.Background(), rawURL)
}

// ScanTargetURLWithClient allows passing a custom configured LoryClient
func ScanTargetURLWithClient(ctx context.Context, cli *client.LoryClient, rawURL string) (*types.WebScanResult, error) {
	if cli == nil {
		cli = newDefaultClient()
	}
	return cli.ScanWebTarget(ctx, rawURL)
}
