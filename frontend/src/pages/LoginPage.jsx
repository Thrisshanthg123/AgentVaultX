import React, { useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { KeyRound, ShieldCheck } from 'lucide-react';
import { PasskeyClientError, useAuth } from '../context/AuthContext';
import { Button, Card, ErrorMessage } from '../components/ui';

/**
 * Private Administrator Passkey Login Page.
 * - Zero username, email, or password fields.
 * - Single primary action: "Sign in with passkey" via WebAuthn (Windows Hello / biometric / PIN).
 * - Displays distinct, clear messages for: no passkey registered, cancelled by user,
 *   browser not supported, backend not reachable, and generic failure.
 * - Contains NO link to /enroll and NO registration UI.
 */
export function LoginPage() {
  const { isAuthenticated, loginWithPasskey } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [error, setError] = useState('');
  const [isAuthenticating, setIsAuthenticating] = useState(false);

  if (isAuthenticated) {
    return <Navigate to="/" replace />;
  }

  const handlePasskeySignIn = async () => {
    setError('');
    setIsAuthenticating(true);

    try {
      await loginWithPasskey();
      const destination = location.state?.from?.pathname || '/';
      navigate(destination, { replace: true });
    } catch (err) {
      if (err instanceof PasskeyClientError) {
        setError(err.message);
      } else {
        setError('Passkey sign-in failed. Please try again.');
      }
    } finally {
      setIsAuthenticating(false);
    }
  };

  return (
    <div className="min-h-screen bg-white flex flex-col items-center justify-center px-4 py-12">
      <div className="w-full max-w-md animate-avx-fade-in">
        <div className="text-center mb-8">
          <div className="w-14 h-14 rounded-2xl bg-[#FEF3C7] border border-amber-300 flex items-center justify-center mx-auto mb-4 shadow-2xs">
            <ShieldCheck className="w-8 h-8 text-[#D97706]" />
          </div>
          <h1 className="text-2xl font-bold text-[#0F172A] tracking-tight">
            AgentVaultX
          </h1>
          <p className="text-sm text-[#475569] mt-1">
            Database Access Control &amp; Audit Console
          </p>
        </div>

        <Card variant="subtle" className="p-7 sm:p-8 text-center">
          <div className="w-12 h-12 rounded-2xl bg-[#FEF3C7] border border-amber-200 flex items-center justify-center mx-auto mb-4">
            <KeyRound className="w-6 h-6 text-[#D97706]" />
          </div>

          <h2 className="text-lg font-bold text-[#0F172A] mb-1">
            Administrator Sign In
          </h2>
          <p className="text-xs text-[#475569] mb-6">
            Authenticate using your device passkey (Windows Hello, biometric sensor, or security PIN).
          </p>

          {error && (
            <div className="mb-5 text-left">
              <ErrorMessage message={error} onDismiss={() => setError('')} />
            </div>
          )}

          <Button
            type="button"
            variant="primary"
            size="lg"
            isLoading={isAuthenticating}
            onClick={handlePasskeySignIn}
            className="w-full"
          >
            <KeyRound className="w-4 h-4 text-[#0F172A]" />
            <span>{isAuthenticating ? 'Verifying passkey...' : 'Sign in with passkey'}</span>
          </Button>
        </Card>
      </div>
    </div>
  );
}
