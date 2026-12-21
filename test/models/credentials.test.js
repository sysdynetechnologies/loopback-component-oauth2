// Copyright IBM Corp. 2016. All Rights Reserved.
// Node module: loopback-component-oauth2
// This file is licensed under the MIT License.
// License text available at https://opensource.org/licenses/MIT

'use strict';
var loopback = require('loopback');
var createModels = require('../../lib/models');

/*
 * A credential is looked up only when it is a plain string: an object in its
 * place would be read by the "where" filter as a query operator.
 */
describe('credential lookups', function() {
  var ACCESS_TOKEN = 'access-token-0123456789abcdefghij';
  var REFRESH_TOKEN = 'refresh-token-0123456789abcdefghi';
  var CODE = 'authorization-code-0123456789abcd';
  var CLIENT_ID = 'client-1';
  var USERNAME = 'driver01';

  var forged = [
    {name: 'a not-equal operator', value: {neq: ''}},
    {name: 'a greater-than operator', value: {gt: ''}},
    {name: 'a pattern operator', value: {like: '.'}},
    {name: 'an "in" operator', value: {inq: [ACCESS_TOKEN, REFRESH_TOKEN, CODE]}},
    {name: 'a list of values', value: [ACCESS_TOKEN, REFRESH_TOKEN, CODE]},
    {name: 'a number', value: 1},
    {name: 'an empty string', value: ''},
    {name: 'no value', value: undefined},
    {name: 'null', value: null},
  ];

  var models, tokenModel, codeModel;

  beforeEach(function(done) {
    var app = loopback();
    var dataSource = loopback.createDataSource({connector: 'memory'});
    loopback.User.attachTo(dataSource);
    loopback.Application.attachTo(dataSource);

    models = createModels(app, {dataSource: dataSource});
    tokenModel = dataSource.models.OAuthAccessToken;
    codeModel = dataSource.models.OAuthAuthorizationCode;

    tokenModel.create({id: ACCESS_TOKEN, appId: CLIENT_ID, userId: 1, refreshToken: REFRESH_TOKEN},
      function(err) {
        if (err) return done(err);
        codeModel.create({id: CODE, appId: CLIENT_ID, userId: 1, redirectURI: ''}, function(err) {
          if (err) return done(err);
          loopback.User.create({username: USERNAME, email: 'driver01@example.com', password: 'secret'}, done);
        });
      });
  });

  function storedTokens(done) {
    tokenModel.count(done);
  }

  it('finds an access token by its value', function(done) {
    models.accessTokens.find(ACCESS_TOKEN, function(err, token) {
      if (err) return done(err);
      expect(token.id).to.equal(ACCESS_TOKEN);
      done();
    });
  });

  it('finds an access token by its refresh token', function(done) {
    models.accessTokens.findByRefreshToken(REFRESH_TOKEN, function(err, token) {
      if (err) return done(err);
      expect(token.id).to.equal(ACCESS_TOKEN);
      done();
    });
  });

  it('finds an authorization code by its value', function(done) {
    models.authorizationCodes.findByCode(CODE, function(err, code) {
      if (err) return done(err);
      expect(code.id).to.equal(CODE);
      done();
    });
  });

  it('finds a user by username', function(done) {
    models.users.findByUsername(USERNAME, function(err, user) {
      if (err) return done(err);
      expect(user.username).to.equal(USERNAME);
      done();
    });
  });

  it('finds a user by username or email', function(done) {
    models.users.findByUsernameOrEmail('Driver01@Example.com', function(err, user) {
      if (err) return done(err);
      expect(user.username).to.equal(USERNAME);
      done();
    });
  });

  it('revokes an access token by its value', function(done) {
    models.accessTokens.delete(CLIENT_ID, ACCESS_TOKEN, 'access_token', function(err) {
      if (err) return done(err);
      storedTokens(function(err, count) {
        if (err) return done(err);
        expect(count).to.equal(0);
        done();
      });
    });
  });

  it('revokes an access token by its refresh token', function(done) {
    models.accessTokens.delete(CLIENT_ID, REFRESH_TOKEN, 'refresh_token', function(err) {
      if (err) return done(err);
      storedTokens(function(err, count) {
        if (err) return done(err);
        expect(count).to.equal(0);
        done();
      });
    });
  });

  forged.forEach(function(credential) {
    describe('with ' + credential.name + ' in place of the credential', function() {
      it('finds no access token', function(done) {
        models.accessTokens.find(credential.value, function(err, token) {
          if (err) return done(err);
          expect(token).to.equal(null);
          done();
        });
      });

      it('finds no access token by refresh token', function(done) {
        models.accessTokens.findByRefreshToken(credential.value, function(err, token) {
          if (err) return done(err);
          expect(token).to.equal(null);
          done();
        });
      });

      it('finds no authorization code', function(done) {
        models.authorizationCodes.find(credential.value, function(err, code) {
          if (err) return done(err);
          expect(code).to.equal(null);
          done();
        });
      });

      it('finds no user by username', function(done) {
        models.users.findByUsername(credential.value, function(err, user) {
          if (err) return done(err);
          expect(user).to.equal(null);
          done();
        });
      });

      it('finds no user by username or email', function(done) {
        models.users.findByUsernameOrEmail(credential.value, function(err, user) {
          if (err) return done(err);
          expect(user).to.equal(null);
          done();
        });
      });

      it('finds no user by username or email within a company', function(done) {
        models.users.findByUsernameOrEmail(credential.value, 'company-1', function(err, user) {
          if (err) return done(err);
          expect(user).to.equal(null);
          done();
        });
      });

      ['access_token', 'refresh_token'].forEach(function(tokenType) {
        it('revokes no token as ' + tokenType, function(done) {
          models.accessTokens.delete(CLIENT_ID, credential.value, tokenType, function(err) {
            if (err) return done(err);
            storedTokens(function(err, count) {
              if (err) return done(err);
              expect(count).to.equal(1);
              done();
            });
          });
        });
      });
    });
  });
});
