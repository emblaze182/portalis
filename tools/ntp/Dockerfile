# The doorbells' time service (tools/ntp_server.py) as one image, for the
# server package. Build context: tools/.
FROM python:3.12-alpine
COPY ntp_server.py /ntp_server.py
CMD ["python", "-u", "/ntp_server.py"]
