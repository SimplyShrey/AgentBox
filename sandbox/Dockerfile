# The image every agent container runs from.
# It contains python3, coreutils and grep, plus the in-sandbox helper.
FROM python:3.12-slim

COPY helper.py /usr/local/lib/agentbox/helper.py

# Strip setuid/setgid bits: with --user and no-new-privileges they are already
# useless, but removing them is cheap defence in depth.
RUN chmod 0755 /usr/local/lib/agentbox /usr/local/lib/agentbox/helper.py \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} + 2>/dev/null || true

WORKDIR /workspace
