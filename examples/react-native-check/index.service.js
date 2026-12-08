// Entry point of a bare React Native app that runs service-check.js. Copy it over index.js
// and write config.json beside it: {"role": "first" | "second", "url": "http://...",
// "directory": "<a directory the app can write to>"}.
import React, {useEffect, useState} from 'react';
import {AppRegistry, Platform, Text} from 'react-native';
import {name as appName} from './app.json';
import config from './config.json';
import {serviceCheck} from './service-check';

function App() {
  const [state, setState] = useState('starting');
  useEffect(() => {
    serviceCheck({...config, platform: Platform.OS}, setState)
      .then(result => { console.log(`ECPQAI_SERVICE PASS ${result}`); setState(`PASS ${result}`); })
      .catch(error => { console.log(`ECPQAI_SERVICE FAIL ${error && (error.status || error.message)}`); setState(`FAIL ${error && (error.status || error.message)}`); });
  }, []);
  return <Text style={{marginTop: 80, fontSize: 18}}>{state}</Text>;
}

AppRegistry.registerComponent(appName, () => App);
