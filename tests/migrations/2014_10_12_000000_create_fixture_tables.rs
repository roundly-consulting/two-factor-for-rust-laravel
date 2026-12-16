use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name").default("user");
            table.string("email").nullable();
            table.timestamps();
            table.soft_deletes();
        })
        .await?;
    // The table the PHP contract test's stub migrates: only the columns the package adds.
    tx.schema()
        .create("contract_users", |table| {
            table.id();
            table.timestamps();
        })
        .await?;
    // A host with its own column names, migrated with the schema helpers.
    tx.schema()
        .create("admins", |table| {
            table.id();
            table.string("username").default("admin");
            table.text("mfa_secret").nullable();
            table.text("mfa_codes").nullable();
            table.timestamp("mfa_confirmed_at").nullable();
            table.big_integer("mfa_last_step").unsigned().nullable();
            table.timestamps();
        })
        .await
}
