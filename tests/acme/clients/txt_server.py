"""
A DNS server for the client tests. It answers TXT queries from files that the clients' hooks
write, named after the record, and knows nothing else.
"""

import pathlib
import socket
import sys

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset

records = pathlib.Path(sys.argv[1])
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(('0.0.0.0', 53))
print('listening', flush=True)

while True:
    data, client = server.recvfrom(4096)
    try:
        query = dns.message.from_wire(data)
        question = query.question[0]
        response = dns.message.make_response(query)
        record = records / str(question.name).rstrip('.').lower()
        if question.rdtype == dns.rdatatype.TXT and record.is_file():
            values = [f'"{value}"' for value in record.read_text().split()]
            response.answer.append(dns.rrset.from_text(question.name, 1, 'IN', 'TXT', *values))
        else:
            response.set_rcode(dns.rcode.NXDOMAIN)
        server.sendto(response.to_wire(), client)
    except Exception as exc:
        print('ignored a query:', exc, flush=True)
