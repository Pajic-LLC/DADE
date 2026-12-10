import os,unittest
from unittest.mock import patch
from dade_render_bootstrap import application
class RenderBootstrapTests(unittest.TestCase):
    def test_missing_configuration_fails_closed(self):
        with patch.dict(os.environ,{},clear=True):
            app=application()
            for path in ("/health","/v1/admin/grants","/v1/activate"):
                status=[]
                body=b"".join(app({"PATH_INFO":path},lambda s,h:status.append(s)))
                self.assertEqual(status,["503 Service Unavailable"])
                self.assertIn(b"not_configured",body)
    def test_ephemeral_storage_fails_closed(self):
        keys=("DEEDS_DATABASE","DEEDS_ROOT_PEM","DEEDS_SIGNING_CREDENTIAL","DEEDS_ADMIN_TOKEN","DEEDS_TERMS_SHA256","DEEDS_ASSETS","DEEDS_KMS_SIGNING_KEY")
        with patch.dict(os.environ,dict.fromkeys(keys,"test"),clear=True),patch("os.path.ismount",return_value=False):
            self.assertEqual(application().__name__,"unavailable")

    def test_public_material_base64_and_bounds(self):
        import base64
        from dade_http import public_material
        with patch.dict(os.environ,{"TEST_B64":base64.b64encode(b"public credential").decode()},clear=True):
            self.assertEqual(public_material("TEST"),b"public credential")
        with patch.dict(os.environ,{"TEST_B64":"bad!"},clear=True):
            with self.assertRaises(ValueError): public_material("TEST")
        with patch.dict(os.environ,{"TEST":"file","TEST_B64":"YQ=="},clear=True):
            with self.assertRaises(ValueError): public_material("TEST")
