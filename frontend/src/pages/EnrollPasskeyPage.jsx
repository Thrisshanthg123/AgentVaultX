import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  browserSupportsWebAuthn,
  startRegistration,
} from '@simplewebauthn/browser';
import { CheckCircle2, KeyRound, ShieldCheck } from 'lucide-react';
import { apiClient } from '../api/client';
import { Button, Card, ErrorMessage, FormField, TextInput } from '../components/ui';
import { THEME } from '../theme';

/**
 * Local Passkey Enrollment Page (/enroll).
 */
export function EnrollPasskeyPage() {
  const navigate = useNavigate();
  const [enrollmentCode, setEnrollmentCode] = useState('');
  const [label, setLabel] = useState('');
  const [error, setError] = useState('');
  const [successMessage, setSuccessMessage] = useState('');
  const [isRegistering, setIsRegistering] = useState(false);

  const trimmedCode = enrollmentCode.trim();

  const handleRegisterPasskey = async (event) => {
    event.preventDefault();
    setError('');
    setSuccessMessage('');

    if (!trimmedCode) {
      setError('Enter the one-time enrollment code generated on the local host.');
      return;
    }

    if (!browserSupportsWebAuthn()) {
      setError('This browser does not support WebAuthn passkeys.');
      return;
    }

    setIsRegistering(true);
    try {
      const optionsPayload = await apiClient.post(
        '/api/auth/passkey/register/options',
        { enrollment_code: trimmedCode },
        { suppress401Redirect: true }
      );

      const attestation = await startRegistration({
        optionsJSON: optionsPayload.options,
      });

      await apiClient.post(
        '/api/auth/passkey/register/verify',
        {
          enrollment_code: trimmedCode,
          challenge_id: optionsPayload.challenge_id,
          credential: attestation,
          label: label.trim() || 'Primary Passkey',
        },
        { suppress401Redirect: true }
      );

      setEnrollmentCode('');
      setSuccessMessage('Passkey enrolled successfully. You can now sign in.');
    } catch (err) {
      if (err?.status === 0) {
        setError('Unable to reach the AgentVaultX backend server.');
      } else if (err?.name === 'NotAllowedError' || err?.name === 'AbortError') {
        setError('Passkey registration was cancelled.');
      } else if (err?.status === 401) {
        setError('Invalid, expired, or already-used enrollment code.');
      } else {
        setError('Passkey enrollment failed. Generate a fresh code and try again.');
      }
    } finally {
      setIsRegistering(false);
    }
  };

  return (
    <div className={`min-h-screen ${THEME.surfaces.page} flex flex-col items-center justify-center px-4 py-12`}>
      <div className="w-full max-w-md animate-avx-fade-in">
        <div className="text-center mb-8">
          <div
            className={`w-14 h-14 rounded-2xl ${THEME.surfaces.iconBadge} flex items-center justify-center mx-auto mb-4 shadow-2xs`}
          >
            <ShieldCheck className={`w-8 h-8 ${THEME.text.iconAccent}`} />
          </div>
          <h1 className={`text-2xl font-bold ${THEME.text.heading} tracking-tight`}>
            Enroll Administrator Passkey
          </h1>
          <p className={`text-sm ${THEME.text.body} mt-1`}>
            Enter the single-use local enrollment code to register a device passkey.
          </p>
        </div>

        <Card variant="subtle" className="p-7 sm:p-8">
          {error && (
            <div className="mb-5">
              <ErrorMessage message={error} onDismiss={() => setError('')} />
            </div>
          )}

          {successMessage ? (
            <div className="text-center space-y-4">
              <div className="w-12 h-12 rounded-2xl bg-[var(--avx-allow-bg)] border border-[var(--avx-allow-border)] flex items-center justify-center mx-auto">
                <CheckCircle2 className="w-6 h-6 text-[var(--avx-allow-text)]" />
              </div>
              <p className={`text-sm font-semibold ${THEME.text.heading}`}>
                {successMessage}
              </p>
              <Button
                type="button"
                variant="primary"
                size="lg"
                onClick={() => navigate('/login', { replace: true })}
                className="w-full"
              >
                Continue to Sign In
              </Button>
            </div>
          ) : (
            <form
              onSubmit={handleRegisterPasskey}
              autoComplete="off"
              noValidate
              className="space-y-4"
            >
              <FormField id="enrollment-code-input" label="One-Time Enrollment Code">
                <TextInput
                  id="enrollment-code-input"
                  name="enrollment_code"
                  value={enrollmentCode}
                  onChange={(e) => setEnrollmentCode(e.target.value)}
                  disabled={isRegistering}
                  placeholder="One-time enrollment code"
                  className="font-mono"
                />
              </FormField>

              {trimmedCode.length > 0 && (
                <div className="space-y-4 pt-2 animate-avx-fade-in">
                  <FormField id="passkey-label-input" label="Device Label (Optional)">
                    <TextInput
                      id="passkey-label-input"
                      name="label"
                      value={label}
                      onChange={(e) => setLabel(e.target.value)}
                      disabled={isRegistering}
                      placeholder="Device label"
                    />
                  </FormField>

                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    isLoading={isRegistering}
                    className="w-full"
                  >
                    <KeyRound className={`w-4 h-4 ${THEME.text.heading}`} />
                    <span>
                      {isRegistering ? 'Registering passkey...' : 'Register passkey'}
                    </span>
                  </Button>
                </div>
              )}
            </form>
          )}
        </Card>
      </div>
    </div>
  );
}
