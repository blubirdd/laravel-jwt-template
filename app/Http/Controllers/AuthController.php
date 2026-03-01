<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Controller;
use App\Models\Auth\UserAccount;
use App\Models\Auth\AuthLog;
use Illuminate\Http\Request;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Validator;
use Tymon\JWTAuth\Facades\JWTAuth;
use Tymon\JWTAuth\Exceptions\JWTException;
use Tymon\JWTAuth\Exceptions\TokenExpiredException;
use Tymon\JWTAuth\Exceptions\TokenInvalidException;

class AuthController extends Controller
{
    // Token durations (in minutes)
    const ACCESS_TOKEN_TTL  = 60;        // 1 hour
    const REFRESH_TOKEN_TTL = 4320;      // 3 days (60 * 24 * 3)

    /**
     * Login — issue access token + set refresh token in HTTP-only cookie
     */
    public function login(Request $request): JsonResponse
    {
        $validator = Validator::make($request->all(), [
            'email'    => 'required|email',
            'password' => 'required|string',
        ]);

        if ($validator->fails()) {
            return response()->json([
                'status'  => 422,
                'error'   => 'Validation failed',
                'details' => $validator->errors(),
            ], 422);
        }

        $account = UserAccount::where('email', $request->email)->first();

        if (!$account || !Hash::check($request->password, $account->password)) {
            $this->logAuth($request, null, 'login_failed', 'Invalid credentials');
            return response()->json([
                'status' => 401,
                'error'  => 'Invalid email or password.',
            ], 401);
        }

        if (!$account->is_active) {
            $this->logAuth($request, $account->id, 'login_failed', 'Account deactivated');
            return response()->json([
                'status' => 403,
                'error'  => 'Account is deactivated. Contact administrator.',
            ], 403);
        }

        // Issue short-lived access token (1 hour)
        JWTAuth::factory()->setTTL(self::ACCESS_TOKEN_TTL);
        $accessToken = JWTAuth::fromUser($account);

        // Issue long-lived refresh token (3 days)
        JWTAuth::factory()->setTTL(self::REFRESH_TOKEN_TTL);
        $refreshToken = JWTAuth::fromUser($account);

        $this->logAuth($request, $account->id, 'login_success');

        // Set refresh token as HTTP-only cookie (not accessible via JS)
        $cookie = Cookie::make(
            name:     'refresh_token',
            value:    $refreshToken,
            minutes:  self::REFRESH_TOKEN_TTL,
            path:     '/api/auth/refresh', // only sent to refresh endpoint
            domain:   null,
            secure:   app()->isProduction(), // HTTPS only in production
            httpOnly: true,
            sameSite: 'Lax',
        );

        return $this->respondWithToken($accessToken, $account)
            ->withCookie($cookie);
    }

    /**
     * Logout — invalidate both tokens, clear cookie
     */
    public function logout(Request $request): JsonResponse
    {
        try {
            // Invalidate access token
            $account = JWTAuth::parseToken()->authenticate();
            JWTAuth::invalidate(JWTAuth::getToken());

            // Invalidate refresh token from cookie if present
            $refreshToken = $request->cookie('refresh_token');
            if ($refreshToken) {
                JWTAuth::setToken($refreshToken)->invalidate();
            }

            $this->logAuth($request, $account?->id, 'logout');
        } catch (JWTException) {
            // Already invalid — still clear cookie
        }

        // Expire the cookie immediately
        $expiredCookie = Cookie::forget('refresh_token');

        return response()->json([
            'status'  => 200,
            'message' => 'Successfully logged out.',
        ])->withCookie($expiredCookie);
    }

    /**
     * Refresh — read refresh token from HTTP-only cookie, issue new access token
     */
    public function refresh(Request $request): JsonResponse
    {
        // Read refresh token from HTTP-only cookie
        $refreshToken = $request->cookie('refresh_token');

        if (!$refreshToken) {
            return response()->json([
                'status' => 401,
                'error'  => 'No refresh token found. Please login again.',
            ], 401);
        }

        try {
            // Validate the refresh token and issue a new access token
            JWTAuth::setToken($refreshToken)->checkOrFail();
            $account = JWTAuth::setToken($refreshToken)->toUser();

            if (!$account) {
                return response()->json(['status' => 401, 'error' => 'User not found.'], 401);
            }

            // Issue new short-lived access token
            JWTAuth::factory()->setTTL(self::ACCESS_TOKEN_TTL);
            $newAccessToken = JWTAuth::fromUser($account);

            // Optionally rotate the refresh token (issue a new one, invalidate old)
            JWTAuth::setToken($refreshToken)->invalidate();
            JWTAuth::factory()->setTTL(self::REFRESH_TOKEN_TTL);
            $newRefreshToken = JWTAuth::fromUser($account);

            $this->logAuth($request, $account->id, 'token_refreshed');

            // Set new refresh token cookie
            $cookie = Cookie::make(
                name:     'refresh_token',
                value:    $newRefreshToken,
                minutes:  self::REFRESH_TOKEN_TTL,
                path:     '/api/auth/refresh',
                domain:   null,
                secure:   app()->isProduction(),
                httpOnly: true,
                sameSite: 'Lax',
            );

            return $this->respondWithToken($newAccessToken, $account)
                ->withCookie($cookie);

        } catch (TokenExpiredException) {
            return response()->json([
                'status' => 401,
                'error'  => 'Session expired. Please login again.',
            ], 401);
        } catch (TokenInvalidException | JWTException $e) {
            return response()->json([
                'status' => 401,
                'error'  => 'Invalid session. Please login again.',
            ], 401);
        }
    }

    /**
     * Me — return authenticated account
     */
    public function me(Request $request): JsonResponse
    {
        try {
            $account = JWTAuth::parseToken()->authenticate();
            if (!$account) {
                return response()->json(['status' => 401, 'error' => 'User not found.'], 401);
            }
            return response()->json(['status' => 200, 'data' => $account]);
        } catch (JWTException) {
            return response()->json(['status' => 401, 'error' => 'Unauthorized.'], 401);
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    protected function respondWithToken(string $accessToken, UserAccount $account): JsonResponse
    {
        return response()->json([
            'status'       => 200,
            'access_token' => $accessToken,
            'token_type'   => 'bearer',
            'expires_in'   => self::ACCESS_TOKEN_TTL * 60, // seconds
            'user' => [
                'id'    => $account->id,
                'name'  => $account->name,
                'email' => $account->email,
            ],
        ]);
        // Note: refresh_token is NOT returned in the JSON body.
        // It is set as an HTTP-only cookie — JS cannot read it.
    }

    protected function logAuth(Request $request, ?int $accountId, string $action, ?string $notes = null): void
    {
        try {
            AuthLog::create([
                'user_account_id' => $accountId,
                'action'          => $action,
                'ip_address'      => $request->ip(),
                'user_agent'      => $request->userAgent(),
                'notes'           => $notes,
            ]);
        } catch (\Exception $e) {
            \Log::error('AuthLog error: ' . $e->getMessage());
        }
    }
}