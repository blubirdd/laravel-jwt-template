<?php

use Illuminate\Support\Facades\Route;
use App\Http\Controllers\AuthController;

/*
|--------------------------------------------------------------------------
| API Routes — routes/api.php
|--------------------------------------------------------------------------
*/

Route::get('/api-status', fn() => response()->json([
    'status'  => 200,
    'message' => 'API is running.',
]));

// ── Auth routes ───────────────────────────────────────────────────────────
Route::prefix('auth')->group(function () {

    // Public
    Route::post('/login', [AuthController::class, 'login']);

    // Needs valid access token
    Route::middleware('auth:api')->group(function () {
        Route::post('/logout', [AuthController::class, 'logout']);
        Route::get('/me',      [AuthController::class, 'me']);
    });

    // Refresh reads from HTTP-only cookie — needs cookie middleware
    // The \Illuminate\Cookie\Middleware\EncryptCookies and
    // \Illuminate\Cookie\Middleware\AddQueuedCookiesToResponse are
    // already in the 'web' middleware group, but API routes don't
    // use them by default. We add them here explicitly for the
    // refresh endpoint so Laravel can read/write the cookie.
    Route::middleware([
        \Illuminate\Cookie\Middleware\EncryptCookies::class,
        \Illuminate\Cookie\Middleware\AddQueuedCookiesToResponse::class,
    ])->group(function () {
        Route::post('/refresh', [AuthController::class, 'refresh']);
    });

});

// ── Protected routes ──────────────────────────────────────────────────────
Route::middleware('auth:api')->group(function () {

    Route::get('/dashboard/stats', fn() => response()->json([
        'status' => 200,
        'data'   => [
            'total_listings' => 1284,
            'active_clients' => 842,
            'deals_closed'   => 96,
            'revenue'        => 42500000,
        ],
    ]));

    Route::get('/auth-logs', function () {
        $logs = \App\Models\Auth\AuthLog::with('userAccount:id,email')
            ->latest()
            ->paginate(50);
        return response()->json(['status' => 200, 'data' => $logs]);
    });

});