from typing import Any

from redforge.reachability import can_reach


def evaluate_attack_path(
    topology: dict[str, Any],
    starting_zone: str,
    steps: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate network reachability for an ordered attack path.

    This checks connectivity only, not exploit success or privilege.
    """
    current_source = starting_zone
    evaluated_steps = []
    path_reachable = True

    for index, step in enumerate(steps, start=1):
        destination = step["host"]
        port = step["port"]

        reachable = can_reach(
            topology,
            current_source,
            destination,
            port,
        )

        evaluated_steps.append({
            "step": index,
            "source": current_source,
            "destination": destination,
            "port": port,
            "reachable": reachable,
        })

        if not reachable:
            path_reachable = False
            break

        current_source = destination

    return {
        "starting_zone": starting_zone,
        "reachable": path_reachable,
        "completed_steps": len(evaluated_steps),
        "total_steps": len(steps),
        "steps": evaluated_steps,
    }
