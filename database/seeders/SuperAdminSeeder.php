<?php

namespace Database\Seeders;

use App\Models\Auth\UserAccount;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Hash;

class SuperAdminSeeder extends Seeder
{
    public function run(): void
    {
        $account = UserAccount::firstOrCreate(
            ['email' => 'superadmin@temp.com'],
            [
                'password'  => Hash::make('123456'),
                'is_active' => true,
            ]
        );

        $this->command->info('Super Admin seeded:');
        $this->command->line(' Email:    superadmin@temp.com');
        $this->command->line(' Password: 12346');
        $this->command->warn(' Change this password immediately after first login!');
    }
}