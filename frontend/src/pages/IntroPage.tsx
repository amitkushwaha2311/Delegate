import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { BrandIntroSequence } from '../components/BrandIntroSequence';

const EXIT_FADE_MS = 450;

export function IntroPage() {
  const navigate = useNavigate();
  const [isExiting, setIsExiting] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleComplete = useCallback(() => {
    setIsExiting(true);
    timerRef.current = window.setTimeout(() => {
      navigate('/home', { replace: true });
    }, EXIT_FADE_MS);
  }, [navigate]);

  const handleSkip = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    navigate('/home', { replace: true });
  }, [navigate]);

  return (
    <main className="dx-intro-page">
      <BrandIntroSequence
        onComplete={handleComplete}
        onSkip={handleSkip}
        isExiting={isExiting}
      />
    </main>
  );
}
