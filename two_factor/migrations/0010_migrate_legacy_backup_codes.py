from django.db import migrations


def migrate_legacy_backup_codes(apps, schema_editor):
    from two_factor.backup_codes import (
        migrate_legacy_backup_codes as run_migration,
    )

    report = run_migration(
        apps_registry=apps,
        db_alias=schema_editor.connection.alias,
        continue_on_error=True,
    )
    if report.migrated_users or report.skipped_users or report.failed:
        print(
            "Recovery-code migration: "
            f"{report.migrated_users} user(s), "
            f"{report.migrated_tokens} token(s) migrated; "
            f"{report.skipped_users} user(s) skipped; "
            f"{len(report.failed)} user(s) failed."
        )
    for user_id, reason in report.failed:
        # Never include raw legacy codes in migration output.
        print(f"  user {user_id}: {reason}")


class Migration(migrations.Migration):
    # The service wraps each user in its own transaction. Keeping the
    # migration non-atomic avoids one huge transaction for large user tables;
    # the operation is idempotent and can be rerun safely.
    atomic = False

    dependencies = [
        ('otp_static', '0001_initial'),
        ('two_factor', '0009_backup_codes'),
    ]

    operations = [
        migrations.RunPython(
            migrate_legacy_backup_codes,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
