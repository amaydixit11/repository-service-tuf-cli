# SPDX-FileCopyrightText: 2023-2024 Repository Service for TUF Contributors
#
# SPDX-License-Identifier: MIT

import json
from typing import Any, Dict, List, Optional

import click
from rich.markdown import Markdown

# TODO: Should we use the global rstuf console exclusively? We do use it for
# `console.print`, but not with `Confirm/Prompt.ask`. The latter uses a default
# console from `rich`. Using a single console everywhere would makes custom
# configuration or, more importantly, patching in tests easier:
# https://rich.readthedocs.io/en/stable/console.html#console-api
# https://rich.readthedocs.io/en/stable/console.html#capturing-output
from repository_service_tuf.cli import console
from repository_service_tuf.cli.admin.delegations import delegations
from repository_service_tuf.cli.admin.helpers import (
    OnlineKeyInfo,
    _configure_delegations,
)
from repository_service_tuf.helpers.api_client import (
    URL,
    Methods,
    request_server,
    send_payload,
    task_status,
)


def _parse_pending_data(pending_roles_resp: Dict[str, Any]) -> Dict[str, Any]:
    data = pending_roles_resp.get("data")
    if data is None:
        error = "'data' field missing from api server response/file input"
        raise click.ClickException(error)

    pending_roles: Dict[str, Dict[str, Any]] = data.get("metadata", {})
    if len(pending_roles) == 0:
        raise click.ClickException("No metadata available for signing")

    return pending_roles


def _get_pending_roles(settings: Any) -> Dict[str, Dict[str, Any]]:
    """Get dictionary of pending roles for signing."""
    response = request_server(
        settings.SERVER,
        URL.METADATA_SIGN.value,
        Methods.GET,
        headers=settings.HEADERS,
    )
    if response.status_code != 200:
        raise click.ClickException(
            f"Failed to fetch metadata for signing. Error: {response.text}"
        )

    return _parse_pending_data(response.json())


def _get_online_key_catalog(settings: Any) -> List[OnlineKeyInfo]:
    """Fetch the active, trusted online-key catalogue from API config."""
    response = request_server(
        settings.SERVER,
        URL.CONFIG.value,
        Methods.GET,
        headers=settings.HEADERS,
    )
    if response.status_code != 200:
        raise click.ClickException(
            "Failed to retrieve online keys from RSTUF config: "
            f"{response.text}"
        )

    try:
        data = response.json()["data"]
        raw_keys = data["online_keys"]
        if not isinstance(raw_keys, list):
            raise ValueError("online_keys is not a list")
        online_keys = [OnlineKeyInfo.from_api(key) for key in raw_keys]
    except (KeyError, TypeError, ValueError) as e:
        raise click.ClickException(
            "The API config response does not contain a valid online_keys "
            "catalogue. Upgrade the API before selecting role-specific keys."
        ) from e

    keyids = [key.keyid for key in online_keys]
    if len(keyids) != len(set(keyids)):
        raise click.ClickException(
            "The API config response contains duplicate online keyids."
        )
    return online_keys


DEFAULT_PATH = "delegations-new.json"


@delegations.command()  # type: ignore
@click.option(
    "--out",
    is_flag=False,
    flag_value=DEFAULT_PATH,
    help=f"Write output JSON result to FILENAME (default: '{DEFAULT_PATH}')",
    type=click.File("w"),
    required=False,
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help=(
        "Run sign in dry-run mode without sending result to API. "
        "Ignores options and configurations related to API."
    ),
)
@click.pass_context
def new(
    context: click.Context,
    out: Optional[click.File],
    dry_run: bool,
) -> None:
    """
    Perform creation of new Targets (delegation) metadata.

    * If `--out [FILENAME]` is passed, result is written to local FILENAME
    (in addition to being sent to the API).

    * If `--dry-run` is passed, result is not sent to the API.
    You can still pass `--out [FILENAME]` to store the result locally.
    """
    console.print("\n", Markdown("# New Targets Metadata Tool"))
    settings = context.obj["settings"]

    # Make sure user understands that result will be send to the API and if the
    # the user wants something else should use '--dry-run'.
    if settings.get("SERVER") is None and not dry_run:
        raise click.ClickException(
            "Either '--api-sever' admin option/'SERVER' in RSTUF config or "
            "'--dry-run' needed"
        )

    online_keys: List[OnlineKeyInfo] = []
    if settings.get("SERVER") and not dry_run:
        online_keys = _get_online_key_catalog(settings)

    delegations = _configure_delegations(online_keys)
    payload = {"delegations": delegations.to_dict()}

    if out:
        json.dump(
            payload,
            out,  # type: ignore
            indent=2,
        )
        console.print(f"Saved result to '{out.name}'")

    if settings.get("SERVER") and not dry_run:
        console.print(f"\nSending new Metadata delegation {settings.SERVER}")
        task_id = send_payload(
            settings,
            URL.DELEGATIONS.value,
            payload,
            "Metadata delegation add accepted.",
            "New Metadata finished.",
        )
        task_status(task_id, settings, "New Metadata status:")
        console.print("\nNew Metadata created and sent to the API!\n")
