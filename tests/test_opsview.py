import unittest
from unittest import mock

from opsview import Opsview


class ReloadConfigTest(unittest.TestCase):
    def reload_url(self, api_version, **kwargs):
        client = Opsview('opsview.example.com', token='token')
        with mock.patch('opsview.opsview.requests.request') as request:
            request.return_value.json.return_value = {
                'api_version': api_version
            }
            client.reload_config(**kwargs)
        method, url = request.call_args[0]
        self.assertEqual(method, 'POST')
        return url

    def test_asynchronous_by_default(self):
        self.assertEqual(
            self.reload_url('4.6'),
            'https://opsview.example.com:443/rest/reload?asynchronous=1'
        )

    def test_synchronous(self):
        self.assertEqual(
            self.reload_url('4.6', asynchronous=False),
            'https://opsview.example.com:443/rest/reload'
        )

    def test_synchronous_before_4_5(self):
        self.assertEqual(
            self.reload_url('4.4'),
            'https://opsview.example.com:443/rest/reload'
        )


if __name__ == '__main__':
    unittest.main()
