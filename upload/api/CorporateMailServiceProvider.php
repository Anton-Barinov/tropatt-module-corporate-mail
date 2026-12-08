<?php
declare(strict_types=1);

namespace Module\Crm\CorporateMail;

use Api\System\Library\Container;
use Api\System\Library\Module\AbstractModuleServiceProvider;
use Api\System\Library\Module\ScheduledTask;
use Module\Crm\CorporateMail\Cron\CorporateMailSyncCronHandler;

final class CorporateMailServiceProvider extends AbstractModuleServiceProvider
{
    public function register(Container $container): void
    {
    }

    public function boot(Container $container): void
    {
    }

    /**
     * @return array<int, ScheduledTask>
     */
    public function getScheduledTasks(): array
    {
        return [
            new ScheduledTask(
                name: 'corporate_mail.sync',
                description: 'Periodic IMAP synchronization for active corporate mailboxes',
                schedule: '*/5 * * * *',
                handler: [CorporateMailSyncCronHandler::class, 'run'],
                enabled: true,
                timeout: 120,
                overlapAllowed: false,
                notifyOnError: false,
            ),
        ];
    }
}