# Shown when logging in, until Pemly is set up.
if [ "$(id -u)" = 0 ] && [ ! -e /etc/pemly/pemly.env ]; then
    printf '\nPemly is installed but not set up yet. To do that, run:\n\n    pemly setup --proxy nginx\n\n'
fi
