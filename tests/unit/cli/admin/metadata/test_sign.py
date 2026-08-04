# SPDX-FileCopyrightText: 2023-2024 Repository Service for TUF Contributors
#
# SPDX-License-Identifier: MIT

import json

import pretend

from repository_service_tuf.cli.admin.metadata import sign
from repository_service_tuf.helpers.api_client import URL
from tests.conftest import _HELPERS, _PAYLOADS, _PEMS, _ROOTS, invoke_command


class TestSign:
    def test_sign_with_previous_root(
        self, monkeypatch, patch_getpass, test_context, update_privkey_prompt
    ):
        inputs = []
        # selections interface
        select_options = iter(("root", "JimiHendrix's Key", "Key PEM File"))
        monkeypatch.setattr(
            f"{_HELPERS}._select",
            lambda *a: next(select_options),
        )
        monkeypatch.setattr(
            f"{_HELPERS}._prompt_private_key", update_privkey_prompt
        )

        with open(f"{_PAYLOADS / 'sign_pending_roles.json'}") as f:
            full_data = json.load(f)

        sign._get_pending_roles = pretend.call_recorder(
            lambda *a, **kw: full_data["data"]["metadata"]
        )
        sign.send_payload = pretend.call_recorder(lambda **kw: "fake-taskid")
        sign.task_status = pretend.call_recorder(lambda *a: "OK")
        api_server = "http://127.0.0.1"
        test_context["settings"].SERVER = api_server
        test_context["settings"].HEADERS = None

        result = invoke_command(sign.sign, inputs, [], test_context)

        with open(_PAYLOADS / "sign.json") as f:
            expected = json.load(f)

        assert result.data["role"] == "root"
        assert (
            result.data["signature"]["keyid"] == expected["signature"]["keyid"]
        )
        assert "Metadata Signed and sent to the API! 🔑" in result.stdout
        assert sign._get_pending_roles.calls == [
            pretend.call(test_context["settings"])
        ]
        assert sign.send_payload.calls == [
            pretend.call(
                settings=result.context["settings"],
                url=URL.METADATA_SIGN.value,
                payload={
                    "role": "root",
                    "signature": {
                        "keyid": "c6d8bf2e4f48b41ac2ce8eca21415ca8ef68c133b47fc33df03d4070a7e1e9cc",  # noqa
                        "sig": "917046f9076eae41876be7c031be149aa2a960fd21f0d52f72128f55d9c423e2ec1632f98c96693dd801bd064e37efd6e5a5d32712fd5701a42099ece6b88c05",  # noqa
                    },
                },
                expected_msg="Metadata sign accepted.",
                command_name="Metadata sign",
            )
        ]
        assert sign.task_status.calls == [
            pretend.call(
                "fake-taskid",
                result.context["settings"],
                "Metadata sign status:",
            )
        ]

    def test_sign_bootstrap_root(
        self,
        monkeypatch,
        test_context,
        patch_getpass,
        update_privkey_prompt,
    ):
        inputs = []
        # selections interface
        select_options = iter(("root", "JimiHendrix's Key", "Key PEM File"))
        monkeypatch.setattr(
            f"{_HELPERS}._select",
            lambda *a: next(select_options),
        )
        monkeypatch.setattr(
            f"{_HELPERS}._prompt_private_key", update_privkey_prompt
        )

        with open(f"{_ROOTS / 'v1.json'}") as f:
            v1_das_root = f.read()

        sign._get_pending_roles = pretend.call_recorder(
            lambda *a, **kw: {"root": json.loads(v1_das_root)}
        )
        sign.send_payload = pretend.call_recorder(lambda **kw: "fake-taskid")
        sign.task_status = pretend.call_recorder(lambda *a: "OK")
        api_server = "http://127.0.0.1"
        test_context["settings"].SERVER = api_server

        result = invoke_command(sign.sign, inputs, [], test_context)

        expected = {
            "keyid": "c6d8bf2e4f48b41ac2ce8eca21415ca8ef68c133b47fc33df03d4070a7e1e9cc",  # noqa
            "sig": "828a659bc34972504b9dab16bc44818b8a7d49ffee2a9021df6a6be4dd3b7a026d1f890b952303d1cf32dda90fbdf60e9fcfeb5f0af6498f0f55cad31c750a02",  # noqa
        }

        assert result.data["role"] == "root"
        assert result.data["signature"]["keyid"] == expected["keyid"]
        assert "Metadata Signed and sent to the API! 🔑" in result.stdout
        assert sign._get_pending_roles.calls == [
            pretend.call(test_context["settings"])
        ]
        assert sign.send_payload.calls == [
            pretend.call(
                settings=result.context["settings"],
                url=URL.METADATA_SIGN.value,
                payload={
                    "role": "root",
                    "signature": {
                        "keyid": "c6d8bf2e4f48b41ac2ce8eca21415ca8ef68c133b47fc33df03d4070a7e1e9cc",  # noqa
                        "sig": "828a659bc34972504b9dab16bc44818b8a7d49ffee2a9021df6a6be4dd3b7a026d1f890b952303d1cf32dda90fbdf60e9fcfeb5f0af6498f0f55cad31c750a02",  # noqa
                    },
                },
                expected_msg="Metadata sign accepted.",
                command_name="Metadata sign",
            )
        ]
        assert sign.task_status.calls == [
            pretend.call(
                "fake-taskid",
                result.context["settings"],
                "Metadata sign status:",
            )
        ]

    def test_sign_dry_run_and_input_option_and_custom_out(
        self,
        monkeypatch,
        test_context,
        patch_getpass,
        update_privkey_prompt,
    ):
        """
        Test that '--dry-run', '--in' and '--out' are compatible options
        without connecting to the API.
        """
        inputs = []
        # selections interface
        select_options = iter(("root", "JimiHendrix's Key", "Key PEM File"))
        monkeypatch.setattr(
            f"{_HELPERS}._select",
            lambda *a: next(select_options),
        )
        monkeypatch.setattr(
            f"{_HELPERS}._prompt_private_key", update_privkey_prompt
        )

        input_path = f"{_PAYLOADS / 'sign_pending_roles.json'}"
        custom_out_path = "custom_sign_path.json"
        args = ["--dry-run", "--in", input_path, "--out", custom_out_path]

        result = invoke_command(
            sign.sign, inputs=inputs, args=args, test_context=test_context
        )

        expected = {
            "keyid": "c6d8bf2e4f48b41ac2ce8eca21415ca8ef68c133b47fc33df03d4070a7e1e9cc",  # noqa
            "sig": "917046f9076eae41876be7c031be149aa2a960fd21f0d52f72128f55d9c423e2ec1632f98c96693dd801bd064e37efd6e5a5d32712fd5701a42099ece6b88c05",  # noqa
        }

        assert result.data["role"] == "root"
        assert result.data["signature"]["keyid"] == expected["keyid"]
        assert result.data["signature"]["sig"] == expected["sig"]
        assert f"Saved result to '{custom_out_path}'" in result.stdout
        assert "Metadata Signed and sent to the API" not in result.stdout

    def test_sign_with_input_option_and_api_server_set(
        self,
        monkeypatch,
        test_context,
        patch_getpass,
        update_privkey_prompt,
    ):
        inputs = []
        # selections interface
        select_options = iter(("root", "JimiHendrix's Key", "Key PEM File"))
        monkeypatch.setattr(
            f"{_HELPERS}._select",
            lambda *a: next(select_options),
        )
        monkeypatch.setattr(
            f"{_HELPERS}._prompt_private_key", update_privkey_prompt
        )

        sign.send_payload = pretend.call_recorder(lambda **kw: "fake-taskid")
        sign.task_status = pretend.call_recorder(lambda *a: "OK")
        sign_input_path = f"{_PAYLOADS / 'sign_pending_roles.json'}"
        test_context["settings"].SERVER = "http://localhost:80"
        args = ["--in", sign_input_path]

        result = invoke_command(sign.sign, inputs, args, test_context)

        expected = {
            "keyid": "c6d8bf2e4f48b41ac2ce8eca21415ca8ef68c133b47fc33df03d4070a7e1e9cc",  # noqa
            "sig": "828a659bc34972504b9dab16bc44818b8a7d49ffee2a9021df6a6be4dd3b7a026d1f890b952303d1cf32dda90fbdf60e9fcfeb5f0af6498f0f55cad31c750a02",  # noqa
        }

        assert result.data["role"] == "root"
        assert result.data["signature"]["keyid"] == expected["keyid"]
        assert "Metadata Signed and sent to the API! 🔑" in result.stdout
        assert sign.send_payload.calls == [
            pretend.call(
                settings=result.context["settings"],
                url=URL.METADATA_SIGN.value,
                payload={
                    "role": "root",
                    "signature": {
                        "keyid": "c6d8bf2e4f48b41ac2ce8eca21415ca8ef68c133b47fc33df03d4070a7e1e9cc",  # noqa
                        "sig": "917046f9076eae41876be7c031be149aa2a960fd21f0d52f72128f55d9c423e2ec1632f98c96693dd801bd064e37efd6e5a5d32712fd5701a42099ece6b88c05",  # noqa
                    },
                },
                expected_msg="Metadata sign accepted.",
                command_name="Metadata sign",
            )
        ]
        assert sign.task_status.calls == [
            pretend.call(
                "fake-taskid",
                result.context["settings"],
                "Metadata sign status:",
            )
        ]

    def test_sign_delegated_targets_role(self, monkeypatch, test_context):
        # Phase 3 characterization: signing a pending DELEGATED (non-root)
        # targets role via the offline async-signing flow. Confirms
        # `metadata sign` selects the delegated role, offers its unsigned
        # (offline) keyids, and sends the signature under that role's name.
        from securesystemslib.signer import CryptoSigner
        from tuf.api.metadata import (
            DelegatedRole,
            Delegations,
            Metadata,
            Signature,
            Targets,
        )

        _SIGN = "repository_service_tuf.cli.admin.metadata.sign"
        offline_key = CryptoSigner.generate_ed25519().public_key
        role_name = "logs"
        delegated = DelegatedRole(
            name=role_name,
            keyids=[offline_key.keyid],
            threshold=1,
            terminating=True,
            paths=["logs/*"],
        )
        trusted_targets = Metadata(
            Targets(
                delegations=Delegations(
                    keys={offline_key.keyid: offline_key},
                    roles={role_name: delegated},
                )
            )
        )
        # The delegation's own (still unsigned) metadata, awaiting an offline
        # signature from its declared offline key.
        role_md = Metadata(Targets())
        pending_roles = {
            role_name: role_md.to_dict(),
            "trusted_targets": trusted_targets.to_dict(),
        }
        fake_sig = Signature(offline_key.keyid, "abcd")

        monkeypatch.setattr(
            f"{_SIGN}._get_pending_roles", lambda *a: pending_roles
        )
        monkeypatch.setattr(f"{_SIGN}._select_role", lambda *a: role_name)
        monkeypatch.setattr(f"{_SIGN}._print_targets", lambda *a: None)
        monkeypatch.setattr(f"{_SIGN}._select_key", lambda keys: keys[0])
        monkeypatch.setattr(
            f"{_SIGN}._add_signature_prompt", lambda md, key: fake_sig
        )

        sign.send_payload = pretend.call_recorder(lambda **kw: "fake-taskid")
        sign.task_status = pretend.call_recorder(lambda *a: "OK")
        test_context["settings"].SERVER = "http://localhost:80"

        result = invoke_command(sign.sign, [], [], test_context)

        # The signature is sent under the delegated role's name, signed by its
        # offline key.
        assert result.data["role"] == role_name
        assert result.data["signature"]["keyid"] == offline_key.keyid
        assert (
            sign.send_payload.calls[0].kwargs["payload"]["role"] == role_name
        )
        # Threshold progress is shown for the offline role.
        assert "0 of threshold 1 signature(s) present" in result.stdout
        assert "Metadata Signed and sent to the API! 🔑" in result.stdout

    def test_sign_dry_run_with_server_config_set(
        self,
        monkeypatch,
        ceremony_inputs,
        client,
        test_context,
        patch_getpass,
        patch_utcnow,
        update_privkey_prompt,
    ):
        """
        Test that '--dry-run' is with higher priority than 'settings.SERVER'.
        """
        # selections interface
        select_options = iter(("root", "JimiHendrix's Key", "Key PEM File"))
        monkeypatch.setattr(
            f"{_HELPERS}._select",
            lambda *a: next(select_options),
        )
        monkeypatch.setattr(
            f"{_HELPERS}._prompt_private_key", update_privkey_prompt
        )

        sign_input_path = f"{_PAYLOADS / 'sign_pending_roles.json'}"
        input_step1, input_step2, input_step3, input_step4 = ceremony_inputs
        # We want to test when only "--dry-run" is used we will not save a file
        # locally and will not send payload to the API.
        # Given that "invoke_command" always saves a file, so the result can be
        # read we cannot use it.
        with client.isolated_filesystem():
            result = client.invoke(
                sign.sign,
                args=["--dry-run", "--in", sign_input_path],
                input="\n".join(
                    input_step1 + input_step2 + input_step3 + input_step4
                ),
                obj=test_context,
                catch_exceptions=False,
            )

        assert "Saved result to " not in result.stdout
        assert "Bootstrap completed." not in result.stdout


class TestSignError:
    def test_sign_no_api_server_and_no_input_option(self):
        result = invoke_command(sign.sign, [], [], std_err_empty=False)

        err_prefix = "Either '--api-server' admin option/'SERVER'"
        err_suffix = "or '--in'"

        assert result.exit_code == 1, result.stderr
        assert err_prefix in result.stderr
        assert err_suffix in result.stderr

    def test_sign_no_api_server_and_no_dry_run_option(self):
        sign_input_path = f"{_PAYLOADS / 'sign_pending_roles.json'}"
        args = ["--in", sign_input_path]

        result = invoke_command(sign.sign, [], args, std_err_empty=False)

        err_prefix = "Either '--api-server' admin option/'SERVER'"
        err_suffix = "or '--dry-run'"
        assert result.exit_code == 1, result.stdout
        assert err_prefix in result.stderr
        assert err_suffix in result.stderr

    def test_sign_with_previous_root_but_wrong_version(
        self, test_context, patch_getpass, monkeypatch
    ):
        inputs = [
            f"{_PEMS / 'JH.ed25519'}",  # Please enter path to encrypted private key  # noqa
        ]
        with open(f"{_ROOTS / 'v2.json'}") as f:
            v2_das_root = f.read()

        sign._get_pending_roles = pretend.call_recorder(
            lambda *a, **kw: {"root": json.loads(v2_das_root)}
        )
        api_server = "http://127.0.0.1"
        test_context["settings"].SERVER = api_server
        # selections interface
        select_options = iter(("root", "JimiHendrix's Key", "Key PEM File"))
        monkeypatch.setattr(
            f"{_HELPERS}._select",
            lambda *a: next(select_options),
        )

        test_result = invoke_command(
            sign.sign, inputs, [], test_context, std_err_empty=False
        )

        assert test_result.exit_code == 1, test_result.stdout
        assert "Previous root v1 needed to sign root v2" in test_result.stderr
        assert sign._get_pending_roles.calls == [
            pretend.call(test_context["settings"])
        ]

    def test_sign_fully_signed_metadata(
        self, test_context, patch_getpass, monkeypatch
    ):
        inputs = [
            f"{_PEMS / 'JH.ed25519'}",  # Please enter path to encrypted private key  # noqa
        ]
        with open("tests/files/payload/ceremony.json", "r") as f:
            ceremony_payload = json.loads(f.read())

        sign._get_pending_roles = pretend.call_recorder(
            lambda *a, **kw: {"root": ceremony_payload["metadata"]["root"]}
        )
        api_server = "http://127.0.0.1"
        test_context["settings"].SERVER = api_server
        # selections interface
        select_options = iter(("root", "JimiHendrix's Key", "Key PEM File"))
        monkeypatch.setattr(
            f"{_HELPERS}._select",
            lambda *a: next(select_options),
        )

        test_result = invoke_command(
            sign.sign, inputs, [], test_context, std_err_empty=False
        )

        assert test_result.exit_code == 1, test_result.stdout
        assert "Metadata already fully signed." in test_result.stderr
        assert sign._get_pending_roles.calls == [
            pretend.call(test_context["settings"])
        ]
