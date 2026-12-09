# Contributing

## Developer Certificate of Origin

Every non-merge commit in a pull request must have a `Signed-off-by:` trailer
matching the commit author's name and email. By signing off, you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/).

Use `git commit -s` to add your sign-off when committing.

To sign off commits already on your branch:
`git rebase --signoff origin/main && git push --force-with-lease`.

The `DCO sign-off` check runs on `pull_request`, so the workflow file comes
from the pull request itself. Any change to `.github/workflows/dco.yml` is a
change to the merge gate and needs explicit review. There is no exemption
for bots: commits made in the GitHub web editor or by a bot need the same
trailer (enable "Require contributors to sign off on web-based commits" in the
repository settings for web commits).
