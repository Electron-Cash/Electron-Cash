#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# -*- mode: python3 -*-
# This file is part of the Electron Cash SPV Wallet
# License: MIT
import unittest
from types import SimpleNamespace
from unittest import mock

from .. import fusion_pb2 as pb
from ..protocol import Protocol
from ..server import FusionServer, Params
from ..util import FusionError


class FakeClient:
    """ Stands in for ClientThread, with the messages a client would send """

    def __init__(self, *messages):
        self.messages = list(messages)
        self.errors = []
        self.connection = mock.Mock()
        self.connection.socket.getpeername.return_value = ('127.0.0.1', 12345)

    def recv(self, *expected_msg_names, timeout=None):
        return self.messages.pop(0)

    def send(self, submsg, timeout=None):
        pass

    def print_error(self, *args):
        pass

    def error(self, msg):
        self.errors.append(msg)
        raise FusionError(f'Rejected client: {msg}')


class TestNewClientJob(unittest.TestCase):

    def test_invalid_tier(self):
        valid_tier = Params.tiers[0]
        invalid_tier = max(Params.tiers) + 1
        server = SimpleNamespace(stopping=False, donation_address=None, is_testnet=False,
                                 waiting_pools={t: mock.Mock() for t in Params.tiers})
        client = FakeClient(pb.ClientHello(version=Protocol.VERSION),
                            pb.JoinPools(tiers=[valid_tier, invalid_tier]))

        with self.assertRaises(FusionError):
            FusionServer.new_client_job(server, client)

        self.assertEqual(client.errors, [f'Invalid tier selected: {invalid_tier}'])
