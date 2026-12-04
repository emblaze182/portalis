# The bench's clock: chrony sets the Docker VM's clock from public time
# servers, so its kernel counts as synchronised and the relays and the
# director tell their time, as they do on a server that keeps its time.
FROM alpine:3
RUN apk add --no-cache chrony
COPY chrony.conf /etc/chrony/chrony.conf
CMD ["chronyd", "-d", "-u", "chrony", "-f", "/etc/chrony/chrony.conf"]
