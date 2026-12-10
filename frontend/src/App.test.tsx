import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import App from './App';

describe('App', () => {
  it('renders the LLM-Shield title', () => {
    render(<App />);
    expect(screen.getByText('LLM-Shield')).toBeTruthy();
  });
});
