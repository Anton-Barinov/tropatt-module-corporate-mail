<?php
declare(strict_types=1);

namespace Module\Crm\CorporateMail\Cron;

use Api\System\Library\Config;
use Api\System\Library\Database\ConnectionManager;
use Module\Crm\CorporateMail\Service\CorporateMailService;
use PDO;
use Throwable;

/**
 * Periodic IMAP synchronization handler invoked by core ModuleCronScheduler.
 */
final class CorporateMailSyncCronHandler
{
    private ?PDO $pdo;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo;
    }

    private function getPdo(): PDO
    {
        if ($this->pdo !== null) {
            return $this->pdo;
        }
        $projectRoot = dirname(__DIR__, 4);
        $apiRoot = $projectRoot . '/api';
        $config = new Config();
        $config->load($apiRoot . '/config/database.php', 'database');
        $connectionManager = new ConnectionManager($config);
        $this->pdo = $connectionManager->connect();
        return $this->pdo;
    }

    /**
     * Sync active mailboxes within a bounded time budget.
     *
     * @return array<string, mixed>
     */
    public function run(): array
    {
        $pdo = $this->getPdo();
        try {
            $stmt = $pdo->query(
                "SELECT organization_id, public_id
                 FROM crm_mail_mailboxes
                 WHERE is_active = 1
                 ORDER BY COALESCE(last_synced_at, '1970-01-01 00:00:00') ASC, id ASC
                 LIMIT 10"
            );
            $mailboxes = $stmt ? ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: []) : [];
        } catch (Throwable $e) {
            return ['ok' => false, 'error' => 'mailbox_query_failed', 'synced' => 0, 'imported' => 0, 'failed' => 0];
        }

        $service = new CorporateMailService($pdo);
        $deadline = hrtime(true) / 1e9 + 25.0;
        $synced = 0;
        $imported = 0;
        $failed = 0;
        $errors = 0;

        foreach ($mailboxes as $row) {
            if (hrtime(true) / 1e9 >= $deadline) {
                break;
            }
            $orgId = (int)($row['organization_id'] ?? 0);
            $pubId = trim((string)($row['public_id'] ?? ''));
            if ($orgId <= 0 || $pubId === '') {
                continue;
            }
            try {
                $res = $service->syncMailbox($orgId, $pubId);
                if (!empty($res['ok'])) {
                    $synced++;
                    $imported += (int)($res['imported_count'] ?? 0);
                    $failed += (int)($res['failed_count'] ?? 0);
                } else {
                    $errors++;
                }
            } catch (Throwable) {
                $errors++;
            }
        }

        return [
            'ok' => true,
            'mailboxes_checked' => count($mailboxes),
            'synced' => $synced,
            'imported' => $imported,
            'failed_uids' => $failed,
            'errors' => $errors,
        ];
    }
}
