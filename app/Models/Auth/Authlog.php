<?php

namespace App\Models\Auth;

use Illuminate\Database\Eloquent\Model;

class AuthLog extends Model
{
    protected $fillable = [
        'user_account_id',
        'action',
        'ip_address',
        'user_agent',
        'notes',
    ];

    public function userAccount()
    {
        return $this->belongsTo(UserAccount::class, 'user_account_id');
    }
}