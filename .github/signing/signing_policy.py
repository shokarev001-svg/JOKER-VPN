"""Fail-closed policy for the protected permanent-signing workflow."""
import argparse


def verify_policy(approve_signing: bool, five_user_routing: bool) -> None:
    if approve_signing and not five_user_routing:
        raise ValueError("five-user routing is required for permanent closed-beta signing")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approve-signing", choices=("true", "false"), required=True)
    parser.add_argument("--enable-five-user-routing", choices=("true", "false"), required=True)
    args = parser.parse_args()
    try:
        verify_policy(
            approve_signing=args.approve_signing == "true",
            five_user_routing=args.enable_five_user_routing == "true",
        )
    except ValueError as error:
        print("SIGNING_POLICY_FAILED: " + str(error))
        return 1
    print("Permanent signing policy verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
