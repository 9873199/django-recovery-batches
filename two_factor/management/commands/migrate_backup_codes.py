from django.core.management.base import BaseCommand, CommandError

from two_factor.backup_codes import (
    LegacyMigrationError, migrate_legacy_backup_codes,
)


class Command(BaseCommand):
    help = (
        "Migrate legacy django-otp StaticToken recovery codes into hashed, "
        "batch-scoped recovery codes. StaticDevice rows are never deleted."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report what would be migrated without writing anything.",
        )
        parser.add_argument(
            "--fail-fast",
            action="store_true",
            help="Stop at the first failed user instead of reporting and continuing.",
        )
        parser.add_argument(
            "--user-id",
            action="append",
            type=int,
            dest="user_ids",
            help="Only migrate the given user id. Can be repeated.",
        )

    def handle(self, *args, **options):
        try:
            report = migrate_legacy_backup_codes(
                user_ids=options.get("user_ids"),
                dry_run=options.get("dry_run", False),
                continue_on_error=not options.get("fail_fast", False),
            )
        except LegacyMigrationError as exc:
            raise CommandError(str(exc)) from exc

        prefix = "Would migrate" if report.dry_run else "Migrated"
        self.stdout.write(
            f"{prefix} {report.migrated_users} user(s) and "
            f"{report.migrated_tokens} token(s); "
            f"skipped {report.skipped_users} user(s); "
            f"{len(report.failed)} user(s) failed."
        )
        for user_id, reason in report.failed:
            self.stderr.write(f"user {user_id}: {reason}")
        if report.failed:
            raise CommandError(
                f"{len(report.failed)} user(s) could not be migrated; "
                "their legacy codes were left in place."
            )
