-- Finer administrative permissions and standard administrator roles (#1126 decisions 2, 7, 9, 12,
-- 14, 16, 17, 18). See the sqlite migration of the same number for the full specification.
--
-- Holds only data statements inside one explicit transaction with XACT_ABORT ON so any failure
-- rolls the entire migration back.

SET XACT_ABORT ON;
BEGIN TRANSACTION;

DECLARE @authserver_id BIGINT;
SELECT @authserver_id = [id]
FROM [resources]
WHERE [resource_identifier] = N'authserver';

IF @authserver_id IS NOT NULL
BEGIN
    DECLARE @now DATETIME2(6) = SYSUTCDATETIME();
    DECLARE @alphabet NVARCHAR(36) = N'0123456789abcdefghijklmnopqrstuvwxyz';
    DECLARE @perm_id BIGINT = 0;
    DECLARE @old_name NVARCHAR(40);
    DECLARE @new_name NVARCHAR(40);
    DECLARE @id_dec NVARCHAR(20);
    DECLARE @prefix NVARCHAR(40);
    DECLARE @v BIGINT;
    DECLARE @id_b36 NVARCHAR(20);
    DECLARE @counter BIGINT;
    DECLARE @cv BIGINT;
    DECLARE @c_b36 NVARCHAR(20);

    WHILE 1 = 1
    BEGIN
        SET @old_name = NULL;
        SELECT TOP 1
            @perm_id = [id],
            @old_name = [permission_identifier]
        FROM [permissions]
        WHERE [resource_id] = @authserver_id
          AND [id] > @perm_id
          AND [permission_identifier] IN (
              N'read-users',
              N'read-clients',
              N'read-settings',
              N'read-audit-log',
              N'support-users',
              N'grant-permissions',
              N'manage-branding',
              N'manage-legal-documents',
              N'manage-resources',
              N'manage-keys',
              N'manage-roles'
          )
        ORDER BY [id];

        IF @old_name IS NULL
            BREAK;

        SET @new_name = @old_name + N'-custom';

        IF EXISTS (
            SELECT 1 FROM [permissions]
            WHERE [resource_id] = @authserver_id AND [permission_identifier] = @new_name
        )
        BEGIN
            SET @id_dec = CAST(@perm_id AS NVARCHAR(20));
            SET @prefix = LEFT(@old_name, 30 - LEN(@id_dec));
            IF RIGHT(@prefix, 1) = N'-'
                SET @prefix = LEFT(@prefix, LEN(@prefix) - 1);
            SET @new_name = @prefix + N'-custom-' + @id_dec;
        END;

        IF EXISTS (
            SELECT 1 FROM [permissions]
            WHERE [resource_id] = @authserver_id AND [permission_identifier] = @new_name
        )
        BEGIN
            SET @v = @perm_id;
            SET @id_b36 = N'';
            WHILE @v > 0
            BEGIN
                SET @id_b36 = SUBSTRING(@alphabet, CAST((@v % 36) AS INT) + 1, 1) + @id_b36;
                SET @v = @v / 36;
            END;

            SET @counter = 1;
            WHILE 1 = 1
            BEGIN
                SET @cv = @counter;
                SET @c_b36 = N'';
                WHILE @cv > 0
                BEGIN
                    SET @c_b36 = SUBSTRING(@alphabet, CAST((@cv % 36) AS INT) + 1, 1) + @c_b36;
                    SET @cv = @cv / 36;
                END;

                SET @new_name = N'custom-' + @id_b36 + N'-' + @c_b36;
                IF NOT EXISTS (
                    SELECT 1 FROM [permissions]
                    WHERE [resource_id] = @authserver_id AND [permission_identifier] = @new_name
                )
                    BREAK;

                SET @counter = @counter + 1;
            END;
        END;

        INSERT INTO [permission_renames] ([permission_id], [old_permission_identifier], [new_permission_identifier], [renamed_at])
        VALUES (@perm_id, @old_name, @new_name, @now);

        UPDATE [permissions]
        SET [permission_identifier] = @new_name, [updated_at] = @now
        WHERE [id] = @perm_id;
    END;

    DELETE FROM [refresh_tokens]
    WHERE EXISTS (
        SELECT 1 FROM [permission_renames] pr
        WHERE CHARINDEX(N' authserver:' + pr.[old_permission_identifier] + N' ', N' ' + [refresh_tokens].[scope] + N' ') > 0
    );

    DELETE FROM [codes]
    WHERE [used] = 0
      AND EXISTS (
          SELECT 1 FROM [permission_renames] pr
          WHERE CHARINDEX(N' authserver:' + pr.[old_permission_identifier] + N' ', N' ' + [codes].[scope] + N' ') > 0
      );

    DELETE FROM [user_consents]
    WHERE EXISTS (
        SELECT 1 FROM [permission_renames] pr
        WHERE CHARINDEX(N' authserver:' + pr.[old_permission_identifier] + N' ', N' ' + [user_consents].[scope] + N' ') > 0
    );

    DELETE FROM [parked_requests]
    WHERE EXISTS (SELECT 1 FROM [permission_renames]);

    INSERT INTO [permissions] ([created_at], [updated_at], [permission_identifier], [description], [resource_id])
    SELECT @now, @now, np.permission_identifier, np.description, @authserver_id
    FROM (
        VALUES
            (N'read-users', N'Read users, groups, memberships, attributes, sessions and consents'),
            (N'read-clients', N'Read clients, without their secrets'),
            (N'read-settings', N'Read settings, brands, legal documents, resources and permissions, and signing keys'' public parts'),
            (N'read-audit-log', N'Read the audit log'),
            (N'support-users', N'Find users, set new passwords, remove two-factor, end sessions, and enable and disable users'),
            (N'grant-permissions', N'Give and take away non-administrative permissions and roles of users and groups, and users in groups'),
            (N'manage-branding', N'Manage brands, their themes and assets, except the fields only authserver:manage changes'),
            (N'manage-legal-documents', N'Manage legal documents'),
            (N'manage-resources', N'Manage resources and their permissions, except what is protected on the authserver resource'),
            (N'manage-keys', N'Rotate and delete signing keys'),
            (N'manage-roles', N'Create, change and delete non-administrative roles: a wide right, reaching every holder, clients too')
    ) AS np(permission_identifier, description)
    WHERE NOT EXISTS (
        SELECT 1 FROM [permissions] ep
        WHERE ep.[resource_id] = @authserver_id AND ep.[permission_identifier] = np.permission_identifier
    );

    DECLARE @created_roles TABLE (
        [id] BIGINT NOT NULL,
        [role_identifier] NVARCHAR(40) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL
    );

    INSERT INTO [roles] ([created_at], [updated_at], [role_identifier], [description], [include_in_id_token], [include_in_access_token])
    OUTPUT INSERTED.[id], INSERTED.[role_identifier] INTO @created_roles ([id], [role_identifier])
    SELECT @now, @now, sr.role_identifier, sr.description, 0, 0
    FROM (
        VALUES
            (N'authserver-administrator', N'Holds authserver:manage'),
            (N'authserver-read-only-administrator', N'Holds authserver:admin-read'),
            (N'authserver-user-administrator', N'Holds authserver:manage-users'),
            (N'authserver-client-administrator', N'Holds authserver:manage-clients'),
            (N'authserver-settings-administrator', N'Holds authserver:manage-settings')
    ) AS sr(role_identifier, description)
    WHERE NOT EXISTS (
        SELECT 1 FROM [roles] r WHERE r.[role_identifier] = sr.role_identifier
    );

    INSERT INTO [roles_permissions] ([created_at], [updated_at], [role_id], [permission_id])
    SELECT @now, @now, cr.[id], p.[id]
    FROM @created_roles cr
    INNER JOIN (
        VALUES
            (N'authserver-administrator', N'manage'),
            (N'authserver-read-only-administrator', N'admin-read'),
            (N'authserver-user-administrator', N'manage-users'),
            (N'authserver-client-administrator', N'manage-clients'),
            (N'authserver-settings-administrator', N'manage-settings')
    ) AS sr(role_identifier, permission_identifier) ON sr.role_identifier = cr.[role_identifier]
    INNER JOIN [permissions] p ON p.[resource_id] = @authserver_id AND p.[permission_identifier] = sr.permission_identifier;
END;

COMMIT TRANSACTION;
