package repository

import (
	"fmt"
	"strings"
)

// AdvertisedHead checks access to the trusted primary without fetching objects,
// changing refs, or binding origin. An empty result means no branch is published.
// An advertised ID is not evidence of valid history or successful publication.
func (repo *Managed) AdvertisedHead(remote, branch string) (string, error) {
	if remote == "" {
		return "", fmt.Errorf("primary Git remote is required")
	}
	if err := ValidateBranch(branch); err != nil {
		return "", err
	}
	output, err := repo.run(nil, 64<<10, "ls-remote", "--refs", "--heads", "--", remote)
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(output))
	if text == "" {
		return "", nil
	}
	var head string
	for line := range strings.SplitSeq(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || !isGitOID(fields[0]) || fields[0] == strings.Repeat("0", 64) {
			return "", fmt.Errorf("primary Git remote advertised an invalid SHA-256 branch head")
		}
		if head != "" || fields[1] != "refs/heads/"+branch {
			return "", fmt.Errorf("primary Git remote must contain only the configured branch %q", branch)
		}
		head = fields[0]
	}
	return head, nil
}
