// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import App from './App';
import { loadConfig } from './config';
import { configureAuth } from './auth';
import './styles.css';

const root = ReactDOM.createRoot(document.getElementById('root')!);

loadConfig()
  .then((cfg) => {
    configureAuth(cfg);
    root.render(
      <React.StrictMode>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </React.StrictMode>,
    );
  })
  .catch((e: unknown) => {
    root.render(
      <div className="center">
        <h2>Access Key Migration Assistant on AWS could not start</h2>
        <p className="error">{e instanceof Error ? e.message : String(e)}</p>
      </div>,
    );
  });
